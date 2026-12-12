"""Safe generation of a Compose override, without the Docker API or socket."""
import json
import os
from pathlib import Path
import tempfile

DEFAULT = tuple(range(13380, 13390))
MIN_PORT = 1024
MAX_PORT = 65535
MAX_PORTS = 64
RESERVED = {8080, 18480}
PREFIX = "# quiet-port-ports: "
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


def active_ports():
    value = os.getenv("QUIET_PORT_ACTIVE_PORTS")
    if value is None:
        return DEFAULT
    return canonical(tuple(int(i) for i in value.split(",") if i))


def desired(directory: Path, current):
    try:
        with (directory / FILE).open(encoding="utf-8") as stream:
            header = stream.readline(512)
    except FileNotFoundError:
        return tuple(current)
    if not header.startswith(PREFIX):
        raise ValueError("Файл настроек портов не распознан")
    return canonical(json.loads(header[len(PREFIX):]))


def render(ports):
    ports = canonical(ports)
    lines = [PREFIX + json.dumps(ports), "services:", "  gateway:", "    environment:",
             f'      QUIET_PORT_ACTIVE_PORTS: "{",".join(map(str,ports))}"',
             "    ports: !override", '      - "127.0.0.1:18480:8080/tcp"']
    for p in ports:
        for proto in ("tcp", "udp"):
            lines.append(f'      - "127.0.0.1:{p}:{p}/{proto}"')
    return "\n".join(lines) + "\n"


def replace(directory, name, ports):
    data = render(ports)
    fd, temp = tempfile.mkstemp(prefix=".ports-", dir=directory)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, directory / name)
    finally:
        Path(temp).unlink(missing_ok=True)


def save(directory: Path, ports, current):
    ports = canonical(ports)
    directory.mkdir(parents=True, exist_ok=True)
    replace(directory, PREVIOUS, current)
    replace(directory, FILE, ports)
    return ports
