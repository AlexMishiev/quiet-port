"""Read only the VPN interface counters; do not inspect packets or destinations."""
import asyncio
from collections import deque
from pathlib import Path

TUN = Path("/sys/class/net/tun0")
WINDOW = 60


def tun_counters(interface=TUN):
    try:
        index = int((interface / "ifindex").read_text())
        rx = int((interface / "statistics/rx_bytes").read_text())
        tx = int((interface / "statistics/tx_bytes").read_text())
    except (OSError, ValueError):
        return None
    return index, rx, tx


class Traffic:
    def __init__(self):
        self.identity = self.base = self.previous = None
        self.samples = deque(maxlen=WINDOW)
        self.changed = asyncio.Event()
        self.session = 0

    def signal(self):
        old, self.changed = self.changed, asyncio.Event()
        old.set()

    def clear(self):
        if self.identity is not None:
            self.identity = self.base = self.previous = None
            self.samples.clear()
            self.signal()

    def record(self, vpn, counters, now):
        if vpn.state != "online" or counters is None:
            self.clear()
            return
        index, rx, tx = counters
        identity = vpn.generation, vpn.profile, index
        if self.previous:
            old_t, old_rx, old_tx = self.previous
        else:
            old_t, old_rx, old_tx = now, rx, tx
        if identity != self.identity or rx < old_rx or tx < old_tx:
            self.identity = identity
            self.session += 1
            self.base = rx, tx
            self.previous = now, rx, tx
            self.samples.clear()
            self.samples.append((0, 0))
            self.signal()
        elif now - old_t >= 0.9:
            elapsed = now - old_t
            self.samples.append((round((rx - old_rx) / elapsed), round((tx - old_tx) / elapsed)))
            self.previous = now, rx, tx
            self.signal()

    def snapshot(self, vpn):
        if vpn.state != "online" or not self.identity or self.identity[:2] != (vpn.generation, vpn.profile):
            return {"active": False}
        _, rx, tx = self.previous
        return {"active": True, "session": self.session, "profile": vpn.profile,
                "rx_bytes": rx - self.base[0], "tx_bytes": tx - self.base[1],
                "history": list(self.samples)}

    async def monitor(self, vpn, state_changed):
        loop = asyncio.get_running_loop()
        while True:
            change = state_changed()
            self.record(vpn, tun_counters() if vpn.state == "online" else None, loop.time())
            if vpn.state != "online":
                await change.wait()
                continue
            delay = max(0.05, self.previous[0] + 1 - loop.time()) if self.previous else 1
            try:
                await asyncio.wait_for(change.wait(), delay)
            except TimeoutError:
                pass
