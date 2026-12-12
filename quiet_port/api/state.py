"""One local gateway runtime and the state-change signal shared by API routes."""
import asyncio
import os
from pathlib import Path

from ..deployment import ports as port_config
from ..networking.forwarder import Forwarder
from ..storage.vault import Vault
from .session import LocalSession

WEB_PORT = int(os.getenv("QUIET_PORT_ADMIN_PORT", "18480"))
PORTS = port_config.active_ports()
ACTIVE_BINDINGS = port_config.active_bindings(PORTS)
PORT_SETTINGS = Path(os.getenv("QUIET_PORT_PORT_SETTINGS", "/port-settings"))
STANDALONE = os.getenv("QUIET_PORT_STANDALONE") == "1"
vault = Vault(Path(os.getenv("QUIET_PORT_DATA", "/data")) / "vault.enc")
mutex = asyncio.Lock()

owner = LocalSession(vault)
update_event = asyncio.Event()


def signal_update():
    global update_event
    previous = update_event
    update_event = asyncio.Event()
    previous.set()

forwarder = Forwarder(PORTS, signal_update)
vpn = forwarder.vpn


async def apply_rules():
    await forwarder.apply_rules((vault.data or {}).get("rules", {}))
