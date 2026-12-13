import asyncio
import contextlib
import logging
import os
from pathlib import Path
import re
import shlex
import time
import unicodedata

LOG = logging.getLogger("uvicorn.error")
KEEPALIVE_TIMEOUT_SECONDS = 120
DIAGNOSTICS = (
    ("profile-evaluation", ("eval config error", "option_error", "options error", "unrecognized option")),
    ("external-pki", ("external pki", "external certificate")),
    ("private-key-password", ("private key password", "private key passphrase", "private_key_password")),
    ("cipher", ("no shared cipher", "no common cipher", "cipher negotiation", "cipher not supported")),
    ("legacy-crypto", ("legacy", "key too small", "ca md too weak", "unsupported signature")),
    ("tls-policy", ("certificate verify", "cert_verify_fail", "tls handshake", "ssl routines", "tls_version")),
    ("tun-setup", ("tun_setup_failed", "tun interface", "tun create", "tun builder", "tuntap", "tuntapconfig")),
    ("network", ("connection timeout", "connection_timeout", "server poll timeout", "network is unreachable", "connection refused", "resolve error", "resolve_error")),
    ("compression", ("compression", "compress_error")),
    ("auth", ("auth_failed", "auth failed", "need creds")),
    ("unexpected-exit", ("connect error", "connect thread exception", "openvpn exception")),
)


async def core_diagnostics(reader):
    seen = set()
    try:
        async for raw in reader:
            lower = raw.decode(errors="ignore").lower()
            for code, phrases in DIAGNOSTICS:
                if code not in seen and any(phrase in lower for phrase in phrases):
                    seen.add(code)
                    LOG.info("Quiet Port/OpenVPN3 diagnostic: %s", code)
    except (OSError, ValueError):
        pass


INLINE = {"ca","cert","key","tls-auth","tls-crypt","tls-crypt-v2","extra-certs"}
OPTIONS = set("""client tls-client dev dev-type proto remote lport nobind persist-key persist-tun
remote-cert-tls verify-x509-name x509-username-field auth-user-pass auth-nocache static-challenge
cipher data-ciphers data-ciphers-fallback auth key-direction tls-version-min tls-version-max
tls-cipher tls-ciphersuites connect-retry connect-retry-max resolv-retry server-poll-timeout connect-timeout push-peer-info
remote-random remote-random-hostname ping ping-restart ping-exit keepalive
explicit-exit-notify reneg-sec sndbuf rcvbuf tun-mtu tun-mtu-extra mssfix
verb mute pull route route-ipv6 route-metric route-delay dhcp-option
redirect-gateway redirect-private route-nopull allow-compression
ignore-unknown-option auth-retry auth-token-user block-outside-dns
ca cert key tls-auth tls-crypt tls-crypt-v2 extra-certs""".split())
SKIP = {"dev","verb","mute","auth-user-pass","persist-tun","ignore-unknown-option",
        "block-outside-dns","allow-compression","auth-retry","auth-token-user"}


def server_fingerprint(value):
    value = value.strip()
    if not value:
        return ""
    if not re.fullmatch(r"(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){31})", value):
        raise ValueError("Укажи полный SHA-256 отпечаток сертификата сервера")
    hex_value = value.replace(":", "").upper()
    return ":".join(hex_value[i:i+2] for i in range(0, 64, 2))


def normalize(text, has_credentials=None, certificate_sha256=""):
    fingerprint = server_fingerprint(certificate_sha256)
    if len(text.encode()) > 196608 or "\x00" in text:
        raise ValueError("Слишком большой или некорректный профиль")
    result, active, tags = [], None, set()
    remote = auth = nobind = False
    local_port = None
    for raw in text.lstrip("\ufeff").splitlines():
        line = raw.strip()
        if active:
            if line == f"</{active}>":
                result.append(line)
                active = None
            elif "<" in line or ">" in line:
                raise ValueError("Некорректный встроенный блок")
            else:
                result.append(line)
            continue
        if not line or line.startswith(("#",";")):
            continue
        if line.startswith("<"):
            match = re.fullmatch(r"<([a-z0-9-]+)>", line)
            if not match or match[1] not in INLINE or match[1] in tags:
                raise ValueError("Профиль содержит неподдерживаемый встроенный блок")
            active = match[1]
            tags.add(active)
            result.append(line)
            continue
        if raw.rstrip().endswith("\\") or any(ord(x)<32 and x not in "\t" for x in raw):
            raise ValueError("Некорректная строка профиля")
        args = shlex.split(line, comments=True)
        if not args: continue
        opt, vals = args[0], args[1:]
        if opt not in OPTIONS:
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,46}", opt):
                raise ValueError("Некорректная директива в профиле")
            raise ValueError("Профиль содержит неподдерживаемую директиву: " + opt)
        if opt in {"dev","dev-type"} and vals != ["tun"]:
            raise ValueError("Поддерживается только интерфейс tun")
        if opt == "lport":
            if (local_port is not None or len(vals) != 1 or
                    not re.fullmatch(r"[0-9]{1,5}", vals[0]) or int(vals[0]) > 65535):
                raise ValueError("Укажи одну директиву lport с числом от 0 до 65535")
            local_port = int(vals[0])
            continue
        # Use the common receive timeout, while preserving the ping interval.
        if opt in {"ping-restart", "ping-exit"}:
            continue
        if opt == "keepalive":
            if len(vals) not in (2, 3) or not all(re.fullmatch(r"[0-9]{1,7}", v) for v in vals):
                raise ValueError("Invalid OpenVPN keepalive")
            opt, args = "ping", ["ping", vals[0]]
        if opt == "nobind":
            nobind = True
        if fingerprint and opt == "x509-username-field":
            continue
        if opt in {"auth-user-pass", "static-challenge"}:
            auth = True
        if opt == "auth-user-pass" and vals:
            raise ValueError("Внешний файл паролей в профиле не поддерживается")
        if opt in INLINE:
            if vals != ["[inline]"]:
                raise ValueError("Загрузи самодостаточный профиль со встроенными сертификатами")
            continue
        if opt == "remote-cert-tls" and vals != ["server"]:
            raise ValueError("Ожидается проверка сертификата сервера")
        if opt == "remote":
            if not vals:
                raise ValueError("В директиве remote нет адреса")
            remote = True
        if opt not in SKIP and opt != "remote-cert-tls":
            result.append(" ".join('"' + part.replace("\\","\\\\").replace('"','\\"') + '"' for part in args))
    if active or "ca" not in tags or not remote:
        raise ValueError("Профиль должен содержать remote и встроенный блок CA")
    if auth and has_credentials is False:
        raise ValueError("Этот профиль OpenVPN требует логин и пароль")
    if local_port and nobind:
        raise ValueError("Фиксированный lport не совместим с nobind")
    if local_port == 0 and not nobind:
        result.append("nobind")
    elif local_port:
        result.append(f"lport {local_port}")
    # Use the Country subject field only with an explicitly pinned leaf cert.
    # Inline CA, EKU and any verify-x509-name rules remain enforced.
    verify_options = ["x509-username-field C", f"peer-fingerprint {fingerprint}"] if fingerprint else []
    login_options = ["auth-user-pass","auth-nocache","auth-retry interact"] if auth or has_credentials else []
    return "\n".join(result + ["dev tun0","remote-cert-tls server"] + verify_options + login_options + [
        "allow-compression no","verb 3",
        "script-security 1", f"ping-restart {KEEPALIVE_TIMEOUT_SECONDS}",
        'pull-filter ignore "ping-restart "', 'pull-filter ignore "ping-exit "',
        'pull-filter ignore "keepalive "',
        "pull-filter ignore \"redirect-gateway\"","pull-filter ignore \"redirect-private\""]) + "\n"


def profile_config(config, username, password, certificate_sha256=""):
    if bool(username) != bool(password):
        raise ValueError("Введи и логин, и пароль или оставь оба поля пустыми")
    if username:
        quoted(username)
        quoted(password)
    return normalize(config, has_credentials=bool(username), certificate_sha256=certificate_sha256)


def quoted(text):
    if not text or any(unicodedata.category(x) in {"Cc","Cf","Cs","Zl","Zp"} for x in text):
        raise ValueError("Пустые строки и управляющие символы не разрешены")
    return '"' + text.replace("\\","\\\\").replace('"','\\"') + '"'


class OpenVPN:
    def __init__(self, directory="/run/quiet-port", on_change=lambda:None):
        self.dir = Path(directory)
        self.on_change = on_change
        self.task = self.process = self.profile = self.challenge = None
        self.state = "offline"
        self.core_input = None
        self.generation = 0

    def set_state(self, value):
        if self.state != value:
            if self.state == "online":
                self.generation += 1
            self.state = value
            self.on_change()

    async def otp(self, value):
        if not re.fullmatch(r"[0-9]{6}", value) or self.state != "otp" or not self.challenge:
            raise ValueError("Invalid or expired one-time code")
        self.challenge = None
        self.set_state("connecting")
        await self.core_send(value)

    async def start(self, key, profile):
        config=profile_config(profile["config"],profile.get("username", ""),profile.get("password", ""),
                              profile.get("certificate_sha256", ""))
        await self.stop()
        self.profile=key
        self.set_state("connecting")
        self.task=asyncio.create_task(self.run(config, profile))

    async def run(self, config, profile):
        # Legacy pins and certificate-subject selectors must never be silently ignored.
        if (profile.get("certificate_sha256")
                or any(line.startswith('"x509-username-field"') for line in config.splitlines())):
            self.set_state("certificate_error")
            return
        retries = 0
        while True:
            online_for = await self.run_v3(config, profile)
            if online_for is None:
                return
            if not profile.get("username") or not profile.get("password") or (retries and online_for < 10):
                self.set_state("auth_failed")
                return
            retries += 1
            LOG.info("Quiet Port/OpenVPN3 diagnostic: reauthenticating after reconnect")
            await asyncio.sleep(1)

    async def run_v3(self, config, profile):
        conf = self.dir / "core.ovpn"
        self.set_state("connecting")
        transport = diagnostics = None
        online_at = None
        needs_reauth = False
        # Keep CA, server EKU and explicit verify-x509-name. Forwarders bind to tun0.
        config = "\n".join(line for line in config.splitlines()
                           if line not in {"script-security 1", "auth-retry interact"}) + "\n"
        try:
            self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(conf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as out:
                out.write(config)
            args = () if "<cert>\n" in config and "<key>\n" in config else ("--no-cert",)
            read_fd, write_fd = os.pipe()
            try:
                self.process = await asyncio.create_subprocess_exec(
                    "quiet-port-ovpn3", *args, str(conf),
                    stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT, pass_fds=(write_fd,),
                    env={**os.environ, "QUIET_PORT_OVPN3_STATUS_FD": str(write_fd)})
            except BaseException:
                os.close(read_fd)
                raise
            finally:
                os.close(write_fd)
            diagnostics = asyncio.create_task(core_diagnostics(self.process.stdout))
            reader = asyncio.StreamReader(limit=128)
            with contextlib.ExitStack() as stack:
                pipe = stack.enter_context(os.fdopen(read_fd, "rb", buffering=0))
                transport, _ = await asyncio.get_running_loop().connect_read_pipe(
                    lambda: asyncio.StreamReaderProtocol(reader), pipe)
                stack.pop_all()  # the transport now owns the pipe
            self.core_input = self.process.stdin
            if profile.get("username"):
                await self.core_send(profile["username"], profile["password"])
            async for raw in reader:
                # No upstream diagnostics, profile or credentials reach API state or container logs.
                message = raw.rstrip(b"\r\n")
                if message.startswith(b"QD:") and re.fullmatch(rb"[A-Z_]{3,35}", message[3:]):
                    LOG.info("Quiet Port/OpenVPN3 event: %s", message[3:].decode("ascii"))
                    if message in {b"QD:NEED_CREDS", b"QD:SESSION_EXPIRED"}:
                        needs_reauth = True
                    continue
                if message == b"QP:otp":
                    self.challenge = True
                    self.set_state("otp")
                elif message in {b"QP:online", b"QP:connecting", b"QP:disconnected"}:
                    self.challenge = None
                    if message == b"QP:online":
                        online_at = time.monotonic()
                        needs_reauth = False
                    self.set_state("online" if message == b"QP:online" else "connecting")
                elif message in {b"QP:auth_failed", b"QP:unsupported", b"QP:certificate_error"}:
                    self.set_state(message[3:].decode("ascii"))
                    break
            if needs_reauth and online_at is not None and self.state not in {"auth_failed", "unsupported", "certificate_error"}:
                self.set_state("connecting")
                return time.monotonic() - online_at
            if needs_reauth and self.state not in {"unsupported", "certificate_error"}:
                self.set_state("auth_failed")
            if self.state not in {"auth_failed", "unsupported", "certificate_error"}:
                LOG.info("Quiet Port/OpenVPN3 diagnostic: event stream ended; state=%s, process=%s",
                         self.state, self.process.returncode)
                self.set_state("error")
        except asyncio.CancelledError:
            LOG.info("Quiet Port/OpenVPN3 diagnostic: connection task cancelled")
            raise
        except (OSError, ValueError) as exc:
            LOG.info("Quiet Port/OpenVPN3 diagnostic: local %s", type(exc).__name__)
            self.set_state("error")
        finally:
            self.challenge = None
            if transport:
                transport.close()
            if self.core_input:
                self.core_input.close()
                self.core_input = None
            if self.process and self.process.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    self.process.terminate()
                try:
                    await asyncio.wait_for(self.process.wait(), 3)
                except TimeoutError:
                    with contextlib.suppress(ProcessLookupError):
                        self.process.kill()
                    await self.process.wait()
            if self.process:
                LOG.info("Quiet Port/OpenVPN3 exit code: %s", self.process.returncode)
            self.process = None
            if diagnostics:
                await diagnostics
            conf.unlink(missing_ok=True)

    async def core_send(self, *values):
        if not self.core_input:
            raise OSError("OpenVPN 3 control channel closed")
        self.core_input.write(("\n".join(values) + "\n").encode())
        await self.core_input.drain()


    async def stop(self):
        self.set_state("offline")
        self.profile=None
        if self.task:
            self.task.cancel()
            with contextlib.suppress(asyncio.CancelledError): await self.task
            self.task=None
        self.challenge=None
