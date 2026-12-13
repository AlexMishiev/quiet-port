"""Bounded, connected UDP associations for an individual forwarding rule."""
import asyncio
from collections import deque
import socket


class Association(asyncio.DatagramProtocol):
    def __init__(self, owner, address):
        self.owner = owner
        self.address = address
        self.transport = self.task = None
        self.queue = deque(maxlen=4)
        self.last = owner.loop.time()

    def connection_made(self, transport):
        if not self.owner.valid(self):
            transport.close()
            return
        self.transport = transport
        try:
            while self.queue:
                transport.sendto(self.queue.popleft())
        except OSError:
            self.owner.drop(self.address, self)

    def datagram_received(self, data, _address):
        if self.owner.valid(self):
            self.last = self.owner.loop.time()
            self.owner.transport.sendto(data, self.address)

    def error_received(self, _error):
        self.owner.drop(self.address, self)

    def connection_lost(self, _error):
        self.transport = None
        self.owner.drop(self.address, self)


class DatagramRelay(asyncio.DatagramProtocol):
    def __init__(self, rule, available):
        self.rule = rule
        self.available = available
        self.loop = asyncio.get_running_loop()
        self.flows = {}
        self.transport = self.sweep = None

    def connection_made(self, transport):
        self.transport = transport
        self.sweep = self.loop.call_later(5, self.expire)

    def expire(self):
        for key, flow in list(self.flows.items()):
            if not self.available() or self.loop.time() - flow.last >= 45:
                self.drop(key, flow)
        if self.transport:
            self.sweep = self.loop.call_later(5, self.expire)

    def valid(self, flow):
        return self.transport is not None and self.flows.get(flow.address) is flow and self.available()

    def datagram_received(self, data, address):
        if not self.available():
            return
        flow = self.flows.get(address)
        if flow is None:
            if len(self.flows) >= 32:
                return
            flow = Association(self, address)
            self.flows[address] = flow
            flow.queue.append(data)
            flow.task = self.loop.create_task(self.join(flow))
        elif flow.transport is None:
            flow.queue.append(data)
        else:
            try:
                flow.transport.sendto(data)
            except OSError:
                self.drop(address, flow)
        flow.last = self.loop.time()

    async def join(self, flow):
        sock = None
        try:
            if not self.valid(flow):
                return
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setblocking(False)
            iface = b"eth0\0" if self.rule["route"] == "direct" else b"tun0\0"
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface)
            sock.connect((self.rule["target"], self.rule["target_port"]))
            await self.loop.create_datagram_endpoint(lambda: flow, sock=sock)
            sock = None
        except (OSError, TimeoutError):
            self.drop(flow.address, flow)
        finally:
            if sock is not None:
                sock.close()

    def drop(self, address, flow):
        if self.flows.get(address) is not flow:
            return
        self.flows.pop(address)
        if flow.task and flow.task is not asyncio.current_task() and not flow.task.done():
            flow.task.cancel()
        if flow.transport:
            flow.transport.abort()
        flow.queue.clear()

    def flush(self):
        for address, flow in list(self.flows.items()):
            self.drop(address, flow)

    def close(self):
        self.flush()
        if self.sweep:
            self.sweep.cancel()
        if self.transport:
            transport,self.transport=self.transport,None
            transport.abort()

    def connection_lost(self, _error):
        self.close()

    def error_received(self, _error):
        pass


async def open_udp(rule, available):
    loop = asyncio.get_running_loop()
    _, protocol = await loop.create_datagram_endpoint(
        lambda: DatagramRelay(rule, available),
        local_addr=("0.0.0.0", rule["port"]),
        family=socket.AF_INET,
    )
    return protocol
