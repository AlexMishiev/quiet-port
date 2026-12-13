"""Runtime listeners; VPN routes are pinned to the matching tunnel."""
import asyncio
import socket

from .targets import allowed_target
from .udp import open_udp
from .vpn import OpenVPN



def rule_key(rule):
    return rule.get("protocol", "tcp"), rule["port"]

async def copy(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    if writer.can_write_eof():
        writer.write_eof()

class Forwarder:
    def __init__(self, ports, notify):
        self.ports = ports
        self.notify = notify
        self.relays = {}
        self.peers = {}
        self.vpn_peers = set()
        self.vpn = OpenVPN(on_change=self.vpn_changed)

    def vpn_changed(self):
        self.notify()
        if self.vpn.state != "online":
            for task in list(self.vpn_peers):
                task.cancel()
            for (protocol, _), (server, rule) in list(self.relays.items()):
                if protocol == "udp" and rule["route"] != "direct":
                    server.flush()

    def route_available(self, rule):
        return rule["route"] == "direct" or self.vpn.profile == rule["route"] and self.vpn.state == "online"

    async def relay(self, reader, writer, rule):
        task=asyncio.current_task()
        use_vpn=rule["route"]!="direct"
        upstream=None
        sock=None
        port=rule["port"]
        if len(self.peers)>=64 or (use_vpn and (self.vpn.profile!=rule["route"] or self.vpn.state!="online")):
            writer.close()
            return
        self.peers[task]=port
        if use_vpn: self.vpn_peers.add(task)
        generation=self.vpn.generation
        try:
            sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            sock.setblocking(False)
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"tun0\0" if use_vpn else b"eth0\0")
            await asyncio.wait_for(asyncio.get_running_loop().sock_connect(sock,(rule["target"],rule["target_port"])),5)
            if use_vpn and (generation!=self.vpn.generation or self.vpn.state!="online" or self.vpn.profile!=rule["route"]):
                return
            src,upstream=await asyncio.open_connection(sock=sock)
            sock=None
            async with asyncio.TaskGroup() as tg:
                tg.create_task(copy(reader,upstream))
                tg.create_task(copy(src,writer))
        except (OSError,TimeoutError,ExceptionGroup):
            pass
        finally:
            if sock: sock.close()
            if upstream: upstream.close()
            writer.close()
            self.peers.pop(task,None)
            self.vpn_peers.discard(task)

    async def apply_rules(self, rules):
        wanted={rule_key(r):r for r in rules.values() if r["enabled"] and r["port"] in self.ports and allowed_target(r["target"])}
        udp_closed=False
        for key,(srv,rule) in list(self.relays.items()):
            if wanted.get(key)!=rule:
                srv.close()
                self.relays.pop(key)
                if key[0]=="tcp":
                    await srv.wait_closed()
                    for task, p in list(self.peers.items()):
                        if p==key[1]: task.cancel()
                else:
                    udp_closed=True
        if udp_closed:
            await asyncio.sleep(0)
        for key, rule in wanted.items():
            if key not in self.relays:
                if key[0]=="udp":
                    srv=await open_udp(rule,lambda r=rule:self.route_available(r))
                else:
                    async def handler(r,w,rule=rule):
                        await self.relay(r,w,rule)
                    srv=await asyncio.start_server(handler,"0.0.0.0",key[1],limit=65536)
                self.relays[key]=(srv,rule)
