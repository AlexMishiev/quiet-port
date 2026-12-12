"""Safe generation of a Compose override, without the Docker API or socket."""
import ipaddress
import json
import os
from pathlib import Path
import tempfile

DEFAULT = tuple(range(13380, 13390))
MIN_PORT = 1024
MAX_PORT = 65535
MAX_PORTS = 64
RESERVED = {8080, 18480}
LOCAL = "127.0.0.1"
PREFIX = "# quiet-port-ports: "
BINDINGS = "# quiet-port-bindings: "
FILE = "ports.compose.yaml"
PREVIOUS = "ports.previous.compose.yaml"


def canonical(values):
    if not isinstance(values, (tuple, list)) or len(values) > MAX_PORTS:
        raise ValueError("Можно указать до 64 локальных портов")
    if any(type(p) is not int or not MIN_PORT <= p <= MAX_PORT or p in RESERVED for p in values):
        raise ValueError("Допустимы порты 1024–65535, кроме 8080 и 18480")
    if len(set(values)) != len(values):
        raise ValueError("Локальные порты не должны повторяться")
    return tuple(sorted(values))


def canonical_bindings(ports, values=None):
    ports = canonical(ports)
    keys = {str(p) for p in ports}
    values = {} if values is None else values
    if not isinstance(values, dict) or set(values) - keys:
        raise ValueError("Адрес привязки должен относиться к выбранному порту")
    out = {}
    for p in ports:
        key = str(p)
        raw = values.get(key,LOCAL)
        try:
            if type(raw) is not str:
                raise ValueError()
            ip = ipaddress.IPv4Address(raw)
            if raw not in {LOCAL,"0.0.0.0"} and (ip.is_loopback or ip.is_multicast or ip.is_reserved):
                raise ValueError()
        except ValueError:
            raise ValueError("Укажи IPv4 Windows, 127.0.0.1 или 0.0.0.0. CIDR не является адресом привязки") from None
        out[key] = str(ip)
    return out


def active_ports():
    value = os.getenv("QUIET_PORT_ACTIVE_PORTS")
    if value is None:
        return DEFAULT
    return canonical(tuple(int(i) for i in value.split(",") if i))


def active_bindings(ports):
    return canonical_bindings(ports,json.loads(os.getenv("QUIET_PORT_ACTIVE_BINDINGS","{}")))


def desired(directory: Path, current, current_bindings=None):
    try:
        with (directory / FILE).open(encoding="utf-8") as stream:
            header = stream.readline(512)
            addresses = stream.readline(4096)
    except FileNotFoundError:
        return tuple(current), canonical_bindings(current,current_bindings)
    if not header.startswith(PREFIX):
        raise ValueError("Файл настроек портов не распознан")
    ports = canonical(json.loads(header[len(PREFIX):]))
    saved = json.loads(addresses[len(BINDINGS):]) if addresses.startswith(BINDINGS) else {}
    return ports, canonical_bindings(ports,saved)


def render(ports, bindings=None):
    ports = canonical(ports)
    bindings = canonical_bindings(ports,bindings)
    packed=json.dumps(bindings,separators=(",",":"))
    lines = [PREFIX + json.dumps(ports), BINDINGS + packed, "services:", "  gateway:",
             "    environment:", f'      QUIET_PORT_ACTIVE_PORTS: "{",".join(map(str,ports))}"',
             f"      QUIET_PORT_ACTIVE_BINDINGS: '{packed}'", "    ports: !override",
             '      - "127.0.0.1:18480:8080/tcp"']
    for p in ports:
        for proto in ("tcp", "udp"):
            lines.append(f'      - "{bindings[str(p)]}:{p}:{p}/{proto}"')
    return "\n".join(lines) + "\n"


def replace(directory, name, ports, bindings=None):
    data = render(ports,bindings)
    fd, temp = tempfile.mkstemp(prefix=".ports-", dir=directory)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, directory / name)
    finally:
        Path(temp).unlink(missing_ok=True)


def save(directory: Path, ports, current, bindings=None, current_bindings=None):
    ports = canonical(ports)
    directory.mkdir(parents=True, exist_ok=True)
    replace(directory, PREVIOUS, current, current_bindings)
    replace(directory, FILE, ports, bindings)
    return ports
