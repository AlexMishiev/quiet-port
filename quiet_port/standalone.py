"""Compose on stdin: no checkout, host mounts, Docker socket, or shell execution."""
import json

from .ports import canonical, canonical_bindings, LOCAL

PROJECT = "quiet-port-standalone"
IMAGE = "ghcr.io/alexmishiev/quiet-port:stable"


def layout(ports=(), bindings=None):
    ports = canonical(ports)
    addresses = canonical_bindings(ports, bindings)
    return {
        "name": PROJECT,
        "services": {"gateway": {
            "image": IMAGE,
            "container_name": PROJECT,
            "ports": [f"{LOCAL}:18480:8080/tcp"] + [
                f"{addresses[str(port)]}:{port}:{port}/{proto}"
                for port in ports for proto in ("tcp", "udp")
            ],
            "environment": {
                "QUIET_PORT_STANDALONE": "1",
                "QUIET_PORT_PORT_SETTINGS": "/data/port-settings",
                "QUIET_PORT_ACTIVE_PORTS": ",".join(map(str, ports)),
                "QUIET_PORT_ACTIVE_BINDINGS": json.dumps(addresses, separators=(",", ":")),
            },
            "cap_drop": ["ALL"],
            "cap_add": ["NET_ADMIN", "NET_RAW"],
            "devices": ["/dev/net/tun:/dev/net/tun"],
            "security_opt": ["no-new-privileges:true"],
            "read_only": True,
            "tmpfs": ["/run/quiet-port:rw,nosuid,nodev,noexec,mode=0700,size=8m",
                      "/tmp:rw,nosuid,nodev,noexec,size=8m"],
            "volumes": ["vault:/data"],
            "healthcheck": {
                "test": ["CMD", "python", "-c", 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:8080/health",timeout=2)'],
                "interval": "6s", "timeout": "3s", "retries": 5,
            },
        }},
        "volumes": {"vault": {"name": PROJECT + "-data"}},
    }


def powershell_command(ports=(), bindings=None):
    model = json.dumps(layout(ports, bindings), separators=(",", ":"))
    # A single-quoted PowerShell string passed as data, never evaluated by a shell in the app.
    return "'" + model.replace("'", "''") + "' | docker compose -p " + PROJECT + " -f - up -d --no-build --wait"


if __name__ == "__main__":
    print(json.dumps(layout()))
