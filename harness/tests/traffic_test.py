"""Component and SSE regression checks for the VPN traffic strip."""
import asyncio
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from starlette.requests import Request
from fastapi import HTTPException

from quiet_port.api import status_routes
from quiet_port.networking.traffic import Traffic, WINDOW


def vpn():
    return SimpleNamespace(state="online", profile="fixture-profile", generation=1)


def request(**headers):
    return Request({"type":"http","headers":[(k.encode(),v.encode()) for k,v in headers.items()]})


class Samples(unittest.TestCase):
    def test_baseline_rate_limit_window_and_reconnect(self):
        current=vpn()
        traffic=Traffic()
        traffic.record(current,(7,100_000,10_000),0)
        traffic.record(current,(7,101_000,10_050),0.3)
        self.assertEqual(traffic.snapshot(current)["history"],[(0,0)])
        traffic.record(current,(7,102_000,11_000),1)
        self.assertEqual(traffic.snapshot(current)["history"],[(0,0),(2000,1000)])
        for delta in range(2,100):
            traffic.record(current,(7,100_000+2_000*delta,10_000+1_000*delta),delta)
        old=traffic.snapshot(current)
        self.assertEqual(len(old["history"]),WINDOW)
        self.assertEqual(old["rx_bytes"],198_000)
        self.assertEqual(old["tx_bytes"],99_000)
        current.state="connecting"
        self.assertEqual(traffic.snapshot(current),{"active":False})
        traffic.record(current,None,100)
        current.state="online"; current.generation+=1
        traffic.record(current,(8,255,511),101)
        new=traffic.snapshot(current)
        self.assertGreater(new["session"],old["session"])
        self.assertEqual(new["history"],[(0,0)])
        self.assertEqual(new["rx_bytes"],0)
        traffic.record(current,(8,12,13),102)
        self.assertGreater(traffic.snapshot(current)["session"],new["session"])


class EventStream(unittest.IsolatedAsyncioTestCase):
    async def test_stream_requires_same_origin_and_live_owner(self):
        with self.assertRaises(HTTPException) as error:
            await status_routes.traffic_events(request(host="localhost:18480"))
        self.assertEqual(error.exception.status_code,401)
        with self.assertRaises(HTTPException) as error:
            await status_routes.traffic_events(request(host="localhost:18480",origin="https://outside.test"))
        self.assertEqual(error.exception.status_code,403)

        current=vpn()
        traffic=Traffic()
        traffic.record(current,(1,0,0),0)
        active=True
        with patch.object(status_routes,"traffic",traffic), patch.object(status_routes,"vpn",current), patch.object(
            status_routes.owner,"authorized",lambda _request:active
        ):
            response=await status_routes.traffic_events(request(host="localhost:18480"))
            self.assertEqual(response.media_type,"text/event-stream")
            body=response.body_iterator
            self.assertTrue((await anext(body)).startswith("retry:"))
            self.assertIn('event: traffic',await anext(body))
            pending=asyncio.create_task(anext(body))
            await asyncio.sleep(0)
            traffic.record(current,(1,388,124),1)
            self.assertIn('"rx_bytes":388,"tx_bytes":124',await asyncio.wait_for(pending,1))
            active=False
            with self.assertRaises(StopAsyncIteration):
                await anext(body)


if __name__=="__main__":
    unittest.main()
