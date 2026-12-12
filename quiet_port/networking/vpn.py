import asyncio
import base64
import contextlib
import os
from pathlib import Path
import re
import shlex
import unicodedata

INLINE = {"ca","cert","key","tls-auth","tls-crypt","tls-crypt-v2","extra-certs"}
OPTIONS = set("""client tls-client dev dev-type proto remote nobind persist-key persist-tun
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


def normalize(text, has_credentials=None):
    if len(text.encode()) > 196608 or "\x00" in text:
        raise ValueError("Слишком большой или некорректный профиль")
    result, active, tags = [], None, set()
    remote = auth = False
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
    login_options = ["auth-user-pass","auth-nocache","auth-retry interact"] if auth or has_credentials else []
    return "\n".join(result + ["dev tun0","remote-cert-tls server"] + login_options + [
        "allow-compression no","verb 2",
        "script-security 1","pull-filter ignore \"redirect-gateway\"","pull-filter ignore \"redirect-private\""]) + "\n"


def profile_config(config, username, password):
    if bool(username) != bool(password):
        raise ValueError("Введи и логин, и пароль или оставь оба поля пустыми")
    if username:
        quoted(username)
        quoted(password)
    return normalize(config, has_credentials=bool(username))


def quoted(text):
    if not text or any(unicodedata.category(x) in {"Cc","Cf","Cs","Zl","Zp"} for x in text):
        raise ValueError("Пустые строки и управляющие символы не разрешены")
    return '"' + text.replace("\\","\\\\").replace('"','\\"') + '"'


class OpenVPN:
    def __init__(self, directory="/run/quiet-port", binary="openvpn", on_change=lambda:None):
        self.dir = Path(directory)
        self.binary = binary
        self.on_change = on_change
        self.writer = self.task = self.process = self.profile = self.challenge = None
        self.state = "offline"
        self.generation = 0

    def set_state(self, value):
        if self.state != value:
            if self.state == "online":
                self.generation += 1
            self.state = value
            self.on_change()

    async def send(self, *lines):
        if self.writer:
            self.writer.write(("\n".join(lines)+"\n").encode())
            await self.writer.drain()

    async def credentials(self, login, password):
        await self.send("username \"Auth\" "+quoted(login),"password \"Auth\" "+quoted(password))

    async def line(self, line, profile):
        if line.startswith(">HOLD:"):
            await self.send("state on", "hold release")
        elif line.startswith(">STATE:"):
            fields=line[7:].split(",")
            if len(fields)>2:
                if fields[1:3] == ["CONNECTED","SUCCESS"]:
                    self.challenge = None
                    self.set_state("online")
                elif fields[1] in {"RECONNECTING","EXITING"} and self.state not in {"otp","auth_failed","unsupported"}:
                    self.set_state("connecting" if fields[1]=="RECONNECTING" else "offline")
        elif line.startswith(">PASSWORD:Verification Failed:"):
            found=re.search(r"\['CRV1:([^:]*):([^:]+):([^:]+):",line)
            if found:
                flags, state, user=found.groups()
                if "R" not in flags or len(state)>256:
                    self.set_state("unsupported")
                    return
                username=base64.b64decode(user,validate=True).decode("utf-8")
                quoted(username)
                quoted(state)
                self.challenge=("dynamic", state, username)
                self.set_state("otp")
            else:
                self.challenge=None
                self.set_state("auth_failed")
        elif line.startswith(">PASSWORD:Need 'Auth' username/password"):
            if not (profile.get("username") and profile.get("password")):
                self.set_state("auth_failed")
                return
            if self.challenge and self.challenge[0]=="dynamic":
                return
            if self.state == "auth_failed":
                return
            if " SC:" in line:
                self.challenge=("static",profile["username"],profile["password"])
                self.set_state("otp")
            else:
                await self.credentials(profile["username"],profile["password"])
        elif line.startswith((">PASSWORD:Need",">NEED-OK:",">NEED-STR:",">WEB_AUTH:",">INFOMSG:OPEN_URL",">INFOMSG:WEB_AUTH",">CR_TEXT:")):
            self.set_state("unsupported")
        elif line.startswith(">FATAL:"):
            if self.state not in {"auth_failed","unsupported"}:
                self.set_state("error")

    async def otp(self, value):
        if not re.fullmatch(r"[0-9]{6}", value) or self.state!="otp" or not self.challenge:
            raise ValueError("Нет запроса кода или код не из шести цифр")
        mode,a,b=self.challenge
        self.challenge=None
        self.set_state("connecting")
        if mode=="static":
            p,c=(base64.b64encode(x.encode()).decode() for x in (b,value))
            await self.credentials(a,"SCRV1:"+p+":"+c)
        else:
            await self.credentials(b,"CRV1::"+a+"::"+value)

    async def start(self, key, profile):
        config=profile_config(profile["config"],profile.get("username", ""),profile.get("password", ""))
        await self.stop()
        self.profile=key
        self.set_state("connecting")
        self.task=asyncio.create_task(self.run(config, profile))

    async def run(self, config, profile):
        socket_path=self.dir/"management.sock"
        conf=self.dir/"active.ovpn"
        try:
            self.dir.mkdir(mode=0o700,parents=True,exist_ok=True)
            socket_path.unlink(missing_ok=True)
            fd=os.open(conf,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
            with os.fdopen(fd,"w") as out:out.write(config)
            self.process=await asyncio.create_subprocess_exec(self.binary,"--config",str(conf),
                "--management",str(socket_path),"unix","--management-client-user","root",
                "--management-hold","--management-query-passwords",
                stdout=asyncio.subprocess.DEVNULL,stderr=asyncio.subprocess.DEVNULL)
            for _ in range(120):
                try:
                    rd,self.writer=await asyncio.open_unix_connection(socket_path,limit=32768)
                    break
                except (FileNotFoundError,ConnectionRefusedError):
                    if self.process.returncode is not None:
                        raise RuntimeError("VPN process ended")
                    await asyncio.sleep(.1)
            else: raise RuntimeError("No management socket")
            while raw:=await rd.readline():
                await self.line(raw.decode(errors="replace").rstrip("\r\n"),profile)
                if self.state in {"auth_failed","unsupported","error"}:
                    break
            if self.state not in {"auth_failed","unsupported","error"}:
                self.set_state("error")
        except asyncio.CancelledError:
            raise
        except (OSError,ValueError,RuntimeError):
            self.set_state("error")
        finally:
            if self.writer:
                self.writer.close()
                self.writer=None
            if self.process and self.process.returncode is None:
                with contextlib.suppress(ProcessLookupError): self.process.terminate()
                try: await asyncio.wait_for(self.process.wait(),3)
                except TimeoutError:
                    with contextlib.suppress(ProcessLookupError): self.process.kill()
                    await self.process.wait()
            self.process=None
            self.challenge=None
            conf.unlink(missing_ok=True)
            socket_path.unlink(missing_ok=True)

    async def stop(self):
        self.set_state("offline")
        self.profile=None
        if self.task:
            self.task.cancel()
            with contextlib.suppress(asyncio.CancelledError): await self.task
            self.task=None
        self.challenge=None
