import asyncio
import base64
import http.client
import json
import socket
import time
from urllib.request import urlopen
import sys
from pathlib import Path

sys.path.insert(0,"/app")
from quiet_port.networking.vpn import OpenVPN, normalize
from quiet_port.api.schemas import validate_backup
from quiet_port.deployment.ports import render
from quiet_port.deployment.standalone import layout, parse_bindings, powershell_command

portable = layout([14543, 13389], {"14543": "192.0.2.10"})
service = portable["services"]["gateway"]
assert service["ports"] == ["127.0.0.1:18480:8080/tcp", "127.0.0.1:13389:13389/tcp",
                             "127.0.0.1:13389:13389/udp", "192.0.2.10:14543:14543/tcp", "192.0.2.10:14543:14543/udp"]
assert service["volumes"] == ["vault:/data"] and "build" not in service
command = powershell_command([14543, 13389], {"14543": "192.0.2.10"})
assert "'13389=127.0.0.1'\n    '14543=192.0.2.10'" in command
assert '"services"' not in command and "@quietPortBindings |" in command
assert layout(*parse_bindings(["13389=127.0.0.1", "14543=192.0.2.10"])) == portable
for args in (["13389=127.0.0.1"] * 2, ["x=127.0.0.1"], ["14543=10.0.0.0/8"]):
    try:
        parse_bindings(args)
    except ValueError:
        pass
    else:
        raise AssertionError("Invalid CLI binding accepted")
for invalid in ("192.0.2.0/24", "127.0.0.1' | command"):
    try:
        powershell_command([14543], {"14543": invalid})
    except ValueError:
        pass
    else:
        raise AssertionError("Invalid standalone binding accepted")

assert 'ports: !override' in render([14443])
assert '"127.0.0.1:14443:14443/udp"' in render([14443])
assert '13380:13380' not in render([14443])
mixed=render([14443,14444],{"14443":"192.0.2.55","14444":"0.0.0.0"})
assert '"192.0.2.55:14443:14443/tcp"' in mixed and '"0.0.0.0:14444:14444/udp"' in mixed
assert '"127.0.0.1:18480:8080/tcp"' in mixed and '"0.0.0.0:18480:8080/tcp"' not in mixed


legacy_id="00000000-0000-0000-0000-000000000005"
validate_backup({"profiles":{},"rules":{legacy_id:{
    "id":legacy_id,"label":"Legacy TCP","port":13380,"target":"192.0.2.8",
    "target_port":80,"route":"direct","enabled":True,
}}})
print("PASS: backward compatibility with rules lacking a protocol")

from cryptography.exceptions import InvalidTag
from quiet_port.storage.vault import Vault
from tempfile import TemporaryDirectory

with TemporaryDirectory() as d:
    disk=Path(d)/"vault.enc"
    v=Vault(disk)
    v.unlock("fixture-master-key",create=True)
    v.data["profiles"]["sample"]={"password":"unique-fixture-password","config":"synthetic-profile-contents"}
    v.save()
    persisted=disk.read_bytes()
    assert b"unique-fixture-password" not in persisted and b"synthetic-profile-contents" not in persisted
    v.lock()
    for bad in (persisted,persisted[:-1]+bytes([persisted[-1]^1])):
        disk.write_bytes(bad)
        try:v.unlock("wrong-master-key" if bad==persisted else "fixture-master-key")
        except InvalidTag:pass
        else:raise AssertionError("vault accepted wrong key or tampered ciphertext")
    disk.write_bytes(persisted)
    v.unlock("fixture-master-key")
    assert v.data["profiles"]["sample"]["password"]=="unique-fixture-password"
print("PASS: vault ciphertext, wrong password and integrity")

async def simulated_challenge():
    vpn=OpenVPN()
    sent=[]
    async def record(*lines): sent.extend(lines)
    vpn.send=record
    p={"username":"fixture-user","password":"fixture-password"}
    await vpn.line(">PASSWORD:Need 'Auth' username/password",p)
    assert sent[-1]=='password "Auth" "fixture-password"'
    u=base64.b64encode(b"fixture-user").decode()
    await vpn.line(f">PASSWORD:Verification Failed: 'Auth' ['CRV1:R,E:session-value:{u}:code?']",p)
    assert vpn.state=="otp"
    await vpn.otp("123456")
    assert sent[-1]=='password "Auth" "CRV1::session-value::123456"'
    assert vpn.challenge is None

asyncio.run(simulated_challenge())
print("PASS: ordinary and dynamic challenge management transcripts")
host="127.0.0.1:18480"
cookie=None

def request(path,body=None,origin=True,service='gateway'):
    global cookie
    c=http.client.HTTPConnection(service,8080,timeout=5)
    headers={"Host":host}
    if cookie:headers["Cookie"]=cookie
    if body is not None:
        headers["Content-Type"]="application/json"
        if origin:headers["Origin"]="http://"+host
    try:
        c.request("GET" if body is None else "POST",path,json.dumps(body) if body is not None else None,headers)
        r=c.getresponse()
        if r.getheader("Set-Cookie"):cookie=r.getheader("Set-Cookie").split(";",1)[0]
        data=r.read()
        return r.status,json.loads(data) if "json" in r.getheader("Content-Type","") else data
    finally:c.close()

def wait(call, description, seconds=25):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:
            value=call()
            if value:return value
        except (OSError, http.client.HTTPException):pass
        time.sleep(.25)
    raise AssertionError(description)

def state(name):
    code, data=request("/api/status")
    if code==200:
        actual=data.get("vpn",{}).get("state")
        if actual in {"error","unsupported","auth_failed"} and actual!=name:
            raise AssertionError(f"VPN expected {name!r}; got {actual!r}")
        return actual==name

def api(path,data, expected=200):
    status,value=request(path,data)
    assert status==expected,(path,status,value)
    return value

wait(lambda:request("/health")[0]==200,"gateway unavailable")
assert "Локальный шлюз" in request("/")[1].decode()
assert request("/api/profiles",{},False)[0]==403
assert request("/api/status")[1]=={"initialized":False,"unlocked":False}
api("/api/unlock",{"password":"fixture-master-2026","create":True})
assert request("/api/status")[1]["project_dir"]==r"C:\Test Projects\Quiet Port"
ip=socket.gethostbyname("fixture")
vpn_ids=[]
for mode in ("plain","mfa","cert"):
    profile=wait(lambda:urlopen("http://fixture:9090/profile/"+mode,timeout=2).read().decode(),"fixture unavailable")
    assert all(x in normalize(profile) for x in ("server-poll-timeout","dev-type","push-peer-info"))
    for bad in ("dev-type tap","up /bin/false"):
        old=profile+"\n"+bad+"\n"
        try:normalize(old)
        except ValueError:pass
        else:raise AssertionError("unsafe profile accepted")
    candidate=dict(name=mode,config=profile)
    api("/api/profiles",{**candidate,"username":"fixture-user"},400)
    if mode!="cert":
        api("/api/profiles",candidate,400)
        candidate.update(username="fixture-user",password="fixture-password")
    else:
        assert "\nauth-user-pass\n" not in normalize(profile)
    api("/api/profiles",{**candidate,"username":"fixture-user\nmanagement 0.0.0.0 3333"},422)
    api("/api/profiles",{**candidate,"config":profile+"\nup /bin/false\n"},400)
    api("/api/profiles",{**candidate,"script_security":3},422)
    vpn_ids.append(api("/api/profiles",candidate)["id"])
assert b"fixture-password" not in json.dumps(request("/api/status")[1]).encode()
direct={"label":"HTTP direct","port":13380,"target":ip,"target_port":9090,"route":"direct","enabled":True}
api("/api/rules",{**direct,"target_port":"9090"},422)
api("/api/rules",{**direct,"target":"127.0.0.1"},422)
api("/api/rules",{**direct,"route":"direct; exec"},422)
api("/api/rules",{**direct,"label":"bad\nlabel"},422)
api("/api/rules",direct)
api("/api/rules",direct,409)
api("/api/rules/00000000-0000-0000-0000-000000000001?new=true",{**direct,"port":13389},404)
assert urlopen("http://gateway:13380/",timeout=4).read().decode()==f"fixture via {ip}"
print("PASS: admin, origin check, profile validation, direct TCP, duplicate port")

def next_sse(r):
    for _ in range(20):
        line=r.readline()
        if not line:
            raise AssertionError("SSE stream closed early")
        if line.startswith(b"data: "):
            return json.loads(line[6:])
    raise AssertionError("No SSE status event")

events=http.client.HTTPConnection("gateway",8080,timeout=6)
events.request("GET","/api/events",headers={"Host":host,"Cookie":cookie,"Origin":"http://"+host})
feed=events.getresponse()
assert feed.status==200 and feed.getheader("Content-Type").startswith("text/event-stream")
before=next_sse(feed)
assert before["unlocked"] and 14443 not in before["ports"]
assert before["project_dir"]==r"C:\Test Projects\Quiet Port"
api("/api/ports",{"ports":[14443]},409)
api("/api/ports",{"ports":[18480]},400)
api("/api/ports",{"ports":[14443,14443]},400)
api("/api/ports",{"ports":before["ports"]+[14443]})
pushed=next_sse(feed)
assert 14443 in pushed["desired_ports"] and 14443 not in pushed["ports"]
assert pushed["desired_bindings"]["14443"]=="127.0.0.1"
api("/api/ports",{"ports":pushed["desired_ports"],"bindings":{"14443":"192.0.2.0/24"}},400)
api("/api/ports",{"ports":pushed["desired_ports"],"bindings":{"14443":"0.0.0.0"}},409)
api("/api/ports",{"ports":pushed["desired_ports"],"bindings":{"14443":"0.0.0.0"},"confirm_external":True})
now=next_sse(feed)
assert now["desired_bindings"]["14443"]=="0.0.0.0" and "14443" not in now["port_bindings"]
assert now["port_bindings"]["13380"]=="127.0.0.1"
api("/api/rules",{**direct,"port":14443},409)
events.close()
status,icon=request("/assets/favicon.svg")
assert status==200 and b"<svg" in icon
print("PASS: favicon and per-port binding, rejecting CIDR and unconfirmed external access")
print("PASS: SSE push and validated Compose pending vs active ports")

def udp_check(port,payload,server="gateway",receive=True):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.settimeout(1 if receive else .3)
        sock.sendto(payload,(server,port))
        if receive:
            assert sock.recv(4096)==b"udp-echo:"+payload
        else:
            try:sock.recv(4096)
            except (TimeoutError,ConnectionRefusedError):pass
            else:raise AssertionError("a disconnected/disabled UDP rule replied")

udp_direct={**direct,"label":"UDP direct","protocol":"udp","target_port":9091}
udp_id=api("/api/rules",udp_direct)["id"]
api("/api/rules",udp_direct,409)
udp_check(13380,b"direct-1")
api("/api/rules/"+udp_id,{**udp_direct,"enabled":False})
udp_check(13380,b"disabled",receive=False)
api("/api/rules/"+udp_id,udp_direct)
udp_check(13380,b"direct-2")
assert urlopen("http://gateway:13380/",timeout=4).read()
print("PASS: TCP and UDP share a port; UDP disable and rebind work")

for i,key in enumerate(vpn_ids):
    port=13381+i
    tunnel={"label":"inside tunnel","port":port,"target":f"10.212.{240+i}.1","target_port":9090,"route":key,"enabled":True}
    api("/api/rules",tunnel)
    api("/api/rules",{**tunnel,"protocol":"udp","target_port":9091})
    udp_check(port,b"before VPN",receive=False)
    api("/api/profiles/"+key+"/connect",{})
    if i==1:
        wait(lambda:state("otp"),"static challenge not presented")
        api("/api/vpn/otp",{"code":"123456"})
    wait(lambda:state("online"),"VPN did not come up")
    assert urlopen(f"http://gateway:{port}/",timeout=5).read().decode()==f"fixture via 10.212.{240+i}.1"
    udp_check(port,b"through tunnel")
    if i:
        # The old rule must not work through this different tunnel.
        try:urlopen("http://gateway:13381/",timeout=3).read()
        except (OSError,http.client.HTTPException):pass
        else:raise AssertionError("rule crossed profiles")
    api("/api/vpn/disconnect",{})
    udp_check(port,b"after VPN",receive=False)
    udp_check(13380,b"direct survives")
    try:urlopen(f"http://gateway:{port}/",timeout=3).read()
    except (OSError,http.client.HTTPException):pass
    else:raise AssertionError("VPN rule did not fail closed")
    print("PASS: real OpenVPN with "+("user/password only","six-digit challenge","client certificate only")[i]+", tunneled TCP/UDP and disconnect")

api("/api/lock",{})
assert request("/api/status")[1]["unlocked"] is False
try:urlopen("http://gateway:13380/",timeout=2).read()
except (OSError,http.client.HTTPException):pass
else:raise AssertionError("locked gateway left a direct port open")
time.sleep(2.1)
api("/api/unlock",{"password":"fixture-master-2026"})
assert len(request("/api/status")[1]["profiles"])==3
assert urlopen("http://gateway:13380/",timeout=4).read()
print("PASS: lock closes listeners; encrypted state restores on unlock")

time.sleep(2.1)
api("/api/export",{"password":"wrong-master-key"},401)
time.sleep(2.1)
status, encrypted=request("/api/export",{"password":"fixture-master-2026"})
assert status==200 and encrypted[:4]==b"PK\x03\x04"
assert b"fixture-password" not in encrypted
from io import BytesIO
import pyzipper
with pyzipper.AESZipFile(BytesIO(encrypted)) as z:
    entry=z.infolist()[0]
    assert entry.flag_bits&1 and entry.wz_aes_strength==3
    try:z.read(entry)
    except RuntimeError:pass
    else:raise AssertionError("ZIP readable without password")
payload=base64.b64encode(encrypted).decode()
assert request("/api/import",{"password":"wrong-master-key","archive":payload},service="restored")[0]==400
assert request("/api/status",service="restored")[1]["initialized"] is False
time.sleep(2.1)
assert request("/api/import",{"password":"fixture-master-2026","archive":payload},service="restored")[0]==200
new=request("/api/status",service="restored")[1]
assert new["project_dir"] is None
assert {p["name"] for p in new["profiles"]}=={"plain","mfa","cert"}
assert len(new["rules"])==8 and new["vpn"]["state"]=="offline"
assert sum(x["protocol"]=="udp" for x in new["rules"])==4
udp_check(13380,b"restored UDP","restored")
assert request("/api/import",{"password":"fixture-master-2026","archive":payload},service="restored")[0]==409
assert urlopen("http://restored:13380/",timeout=4).read()
for gif in ("help-vpn.gif","help-ports.gif"):
    status,img=request("/assets/"+gif,service="restored")
    assert status==200 and img.startswith(b"GIF89a") and b"NETSCAPE2.0" in img
    assert tuple(int.from_bytes(img[i:i+2], "little") for i in (6,8))==(1920,1080)
    status,poster=request("/assets/"+gif.replace(".gif",".png"),service="restored")
    assert status==200 and poster.startswith(b"\x89PNG\r\n\x1a\n")
    assert tuple(int.from_bytes(poster[i:i+4], "big") for i in (16,20))==(1920,1080)
print("PASS: AES-256 ZIP, wrong password rejected, clean restore, profiles and rules restored, GIF assets")
