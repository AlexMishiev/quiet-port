"""Exercise actual tunnel transfer and its separate authenticated SSE."""
import http.client
import json
import time
from urllib.request import urlopen

HOST = "127.0.0.1:18480"
headers = {"Host": HOST, "Origin": "http://" + HOST}


def api(path, data=None, expected=200):
    conn = http.client.HTTPConnection("gateway", 8080, timeout=5)
    try:
        conn.request("GET" if data is None else "POST", path,
                     None if data is None else json.dumps(data),
                     {**headers, "Content-Type": "application/json"})
        response = conn.getresponse()
        body = response.read()
        if response.getheader("Set-Cookie"):
            headers["Cookie"] = response.getheader("Set-Cookie").split(";", 1)[0]
        assert response.status == expected, (response.status, body)
        return json.loads(body)
    finally:
        conn.close()


def wait(f, label):
    until = time.monotonic() + 24
    while time.monotonic() < until:
        try:
            result = f()
        except (OSError, http.client.HTTPException):
            pass
        else:
            if result:
                return result
        time.sleep(0.25)
    raise AssertionError(label)


path = "/api/vpn/traffic/events"
wait(lambda: api("/api/status"), "API startup")
api(path, expected=401)
api("/api/unlock", {"password": "fixture-traffic-master-2026", "create": True})
config = wait(lambda: urlopen("http://fixture:9090/profile/no-cn-password", timeout=2).read().decode(), "fixture startup")
key = api("/api/profiles", {"name": "Fixture traffic", "config": config,
                           "username": "fixture-user", "password": "fixture-password"})["id"]
port = api("/api/status")["ports"][0]
api("/api/rules", {"label": "traffic sample", "port": port, "target": "10.212.244.1",
                   "target_port": 9090, "route": key, "enabled": True})
conn = http.client.HTTPConnection("gateway", 8080, timeout=8)
try:
    conn.request("GET", path, headers=headers)
    response = conn.getresponse()
    assert response.status == 200 and response.getheader("Content-Type").startswith("text/event-stream")

    def event():
        while line := response.readline():
            if line.startswith(b"data: "):
                return json.loads(line[6:])
        raise AssertionError("SSE stream unexpectedly closed")

    assert event() == {"active": False}
    api("/api/profiles/" + key + "/connect", {})
    first = event()
    assert first["active"] and first["profile"] == key, first
    assert first["rx_bytes"] == first["tx_bytes"] == 0, first
    assert urlopen(f"http://gateway:{port}/", timeout=4).read().decode() == "fixture via 10.212.244.1"
    rolling = event()
    for _ in range(4):
        if rolling["rx_bytes"] > 0 and rolling["tx_bytes"] > 0:
            break
        rolling = event()
    assert rolling["rx_bytes"] > 0 and rolling["tx_bytes"] > 0, rolling
    assert any(rx and tx for rx, tx in rolling["history"]), rolling
    assert rolling["session"] == first["session"], rolling
    api("/api/vpn/disconnect", {})
    while (result := event())["active"]:
        pass
    assert result == {"active": False}
    print("PASS: authorized HTTP SSE emits true tun0 bytes in both directions and resets on disconnect")
finally:
    conn.close()
