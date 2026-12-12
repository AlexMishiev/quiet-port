import asyncio
import base64
import binascii
from contextlib import asynccontextmanager, suppress
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import time
from datetime import date
import uuid
import unicodedata
from typing import Literal

from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from .backup import MAX_BASE64, export_zip, read_zip

from . import ports as port_config
from .standalone import powershell_command
from .udp import open_udp
from .vault import Vault
from .vpn import OpenVPN, normalize, quoted

WEB_PORT = int(os.getenv("QUIET_PORT_ADMIN_PORT", "18480"))
PORTS = port_config.active_ports()
ACTIVE_BINDINGS = port_config.active_bindings(PORTS)
PORT_SETTINGS = Path(os.getenv("QUIET_PORT_PORT_SETTINGS", "/port-settings"))
STANDALONE = os.getenv("QUIET_PORT_STANDALONE") == "1"
STATIC = Path(__file__).resolve().parents[1] / "static"
vault = Vault(Path(os.getenv("QUIET_PORT_DATA", "/data")) / "vault.enc")
mutex = asyncio.Lock()
session = None
next_attempt = 0
relays = {}
peers = {}
vpn_peers = set()
update_event = asyncio.Event()


def signal_update():
    global update_event
    previous = update_event
    update_event = asyncio.Event()
    previous.set()


def vpn_changed():
    signal_update()
    if vpn.state != "online":
        for task in list(vpn_peers):
            task.cancel()
        for (protocol, _), (server, rule) in list(relays.items()):
            if protocol == "udp" and rule["route"] != "direct":
                server.flush()


vpn = OpenVPN(on_change=vpn_changed)


def rule_key(rule):
    return rule.get("protocol", "tcp"), rule["port"]


def route_available(rule):
    return rule["route"] == "direct" or vpn.profile == rule["route"] and vpn.state == "online"


def clean_label(value):
    if not value.strip() or any(unicodedata.category(c) in {"Cc","Cf","Cs","Zl","Zp"} for c in value):
        raise ValueError("Некорректное название")
    return value


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Secret(Input):
    password: str = Field(min_length=1,max_length=256)
    create: bool = False


class ImportRequest(Input):
    password: str = Field(min_length=1, max_length=256)
    archive: str = Field(min_length=1, max_length=MAX_BASE64)


class Profile(Input):
    name: str = Field(min_length=1,max_length=80)
    username: str = Field(min_length=1,max_length=256)
    password: str = Field(min_length=1,max_length=256)
    config: str = Field(min_length=1,max_length=196608)

    validate_name = field_validator("name")(clean_label)

    @field_validator("username", "password")
    @classmethod
    def credentials_are_single_line(cls, value):
        quoted(value)
        return value


class Code(Input):
    code: str = Field(pattern=r"^[0-9]{6}$")


class PortLayout(Input):
    ports: list[int] = Field(max_length=port_config.MAX_PORTS)
    bindings: dict[str, str] = Field(default_factory=dict,max_length=port_config.MAX_PORTS)
    confirm_external: bool = False


class Rule(Input):
    label: str = Field(min_length=1,max_length=80)
    port: int = Field(ge=port_config.MIN_PORT, le=port_config.MAX_PORT)
    target: str = Field(max_length=45)
    target_port: int = Field(ge=1,le=65535)
    route: str = Field(max_length=36)
    enabled: bool = True
    protocol: Literal["tcp", "udp"] = "tcp"

    validate_label = field_validator("label")(clean_label)

    @field_validator("port")
    @classmethod
    def valid_local_port(cls, value):
        port_config.canonical([value])
        return value

    @field_validator("target")
    @classmethod
    def valid_target(cls, value):
        target_ipv4(value)
        return value

    @field_validator("route")
    @classmethod
    def valid_route(cls, value):
        if value != "direct" and str(uuid.UUID(value)) != value:
            raise ValueError("Некорректный профиль VPN")
        return value


async def copy(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    if writer.can_write_eof():
        writer.write_eof()


async def relay(reader, writer, rule):
    task=asyncio.current_task()
    use_vpn=rule["route"]!="direct"
    upstream=None
    sock=None
    port=rule["port"]
    if len(peers)>=64 or (use_vpn and (vpn.profile!=rule["route"] or vpn.state!="online")):
        writer.close()
        return
    peers[task]=port
    if use_vpn: vpn_peers.add(task)
    generation=vpn.generation
    try:
        sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        sock.setblocking(False)
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"tun0\0" if use_vpn else b"eth0\0")
        await asyncio.wait_for(asyncio.get_running_loop().sock_connect(sock,(rule["target"],rule["target_port"])),5)
        if use_vpn and (generation!=vpn.generation or vpn.state!="online" or vpn.profile!=rule["route"]):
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
        peers.pop(task,None)
        vpn_peers.discard(task)


async def apply_rules():
    wanted={rule_key(r):r for r in (vault.data or {}).get("rules",{}).values() if r["enabled"] and r["port"] in PORTS}
    udp_closed=False
    for key,(srv,rule) in list(relays.items()):
        if wanted.get(key)!=rule:
            srv.close()
            relays.pop(key)
            if key[0]=="tcp":
                await srv.wait_closed()
                for task, p in list(peers.items()):
                    if p==key[1]: task.cancel()
            else:
                udp_closed=True
    if udp_closed:
        await asyncio.sleep(0)
    for key, rule in wanted.items():
        if key not in relays:
            if key[0]=="udp":
                srv=await open_udp(rule,lambda r=rule:route_available(r))
            else:
                async def handler(r,w,rule=rule):
                    await relay(r,w,rule)
                srv=await asyncio.start_server(handler,"0.0.0.0",key[1],limit=65536)
            relays[key]=(srv,rule)


@asynccontextmanager
async def lifecycle(_):
    os.umask(0o077)
    yield
    vault.lock()
    await apply_rules()
    await vpn.stop()


app = FastAPI(lifespan=lifecycle,docs_url=None,openapi_url=None,redoc_url=None)


@app.middleware("http")
async def local_only(request: Request, call_next):
    host=request.headers.get("host","").lower()
    allowed={f"127.0.0.1:{WEB_PORT}",f"localhost:{WEB_PORT}"}
    if request.url.path=="/health":
        allowed.add("127.0.0.1:8080")
    if host not in allowed:
        return JSONResponse({"detail":"Открой локальный адрес"},403)
    if request.method not in {"GET","HEAD"}:
        if request.headers.get("origin") != "http://"+host:
            return JSONResponse({"detail":"Недопустимый источник запроса"},403)
        length=request.headers.get("content-length","")
        limit = MAX_BASE64 + 4096 if request.url.path == "/api/import" else 260000
        if not length.isascii() or not length.isdigit() or len(length)>8 or int(length)>limit:
            return JSONResponse({"detail":"Некорректный размер запроса"},413)
        if request.headers.get("content-type","").split(";")[0]!="application/json":
            return JSONResponse({"detail":"Ожидается JSON"},415)
    response=await call_next(request)
    if request.method=="POST" and response.status_code<400:
        signal_update()
    response.headers.update({"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
        "Referrer-Policy":"no-referrer","Content-Security-Policy":
        "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"})
    return response


@app.exception_handler(422)
async def invalid(_request, _error):
    return JSONResponse({"detail":"Проверь обязательные поля и формат значений"},422)


def authorized(request):
    token=request.cookies.get("quiet-port-session","")
    return session and token and secrets.compare_digest(token,session) and vault.data is not None


def require(request):
    if not authorized(request):
        raise HTTPException(401,"Хранилище заблокировано")


@app.get("/health")
def health(): return {"ok":True}


@app.get("/")
def root(): return FileResponse(STATIC/"index.html")


@app.get("/assets/{name}")
def asset(name: str):
    if name not in {"ui.css","ui.js","help-vpn.gif","help-ports.gif","favicon.svg"}: raise HTTPException(404)
    return FileResponse(STATIC/name)


def snapshot(request):
    base={"initialized":vault.path.exists(),"unlocked":bool(authorized(request))}
    if base["unlocked"]:
        try:
            desired, desired_bindings=port_config.desired(PORT_SETTINGS,PORTS,ACTIVE_BINDINGS)
            settings_error=False
        except (OSError, ValueError):
            desired, desired_bindings=PORTS,ACTIVE_BINDINGS
            settings_error=True
        base.update({"vpn":{"state":vpn.state,"profile":vpn.profile},
          "ports":list(PORTS),"desired_ports":list(desired),"port_settings_error":settings_error,
          "port_bindings":ACTIVE_BINDINGS,"desired_bindings":desired_bindings,
          "ports_configured":os.getenv("QUIET_PORT_ACTIVE_PORTS") is not None,
          "project_dir":None if STANDALONE else os.getenv("QUIET_PORT_PROJECT_DIR") or None,
          "standalone":STANDALONE,
          "standalone_apply":powershell_command(desired, desired_bindings) if STANDALONE and not settings_error else None,
          "profiles":[{"id":k,"name":p["name"]} for k,p in vault.data["profiles"].items()],
          "rules":[{**r,"protocol":rule_key(r)[0]} for r in vault.data["rules"].values()]})
    return base


@app.get("/api/status")
async def status(request: Request):
    return snapshot(request)


@app.get("/api/events")
async def events(request: Request):
    origin=request.headers.get("origin")
    if (origin and origin!="http://"+request.headers.get("host","")) or request.headers.get("sec-fetch-site")=="cross-site":
        raise HTTPException(403,"Недопустимый источник запроса")

    async def stream():
        last=None
        yield "retry: 1600\n\n"
        while True:
            change=update_event
            data=json.dumps(snapshot(request),ensure_ascii=False,separators=(",",":"))
            if data!=last:
                yield "event: status\ndata: "+data+"\n\n"
                last=data
            try:
                await asyncio.wait_for(change.wait(),20)
            except TimeoutError:
                yield ": heartbeat\n\n"
    return StreamingResponse(stream(),media_type="text/event-stream",headers={
        "X-Accel-Buffering":"no","Cache-Control":"no-store, no-transform"
    })


@app.post("/api/ports")
async def save_ports(request: Request, layout: PortLayout):
    async with mutex:
        require(request)
        try:
            ports=port_config.canonical(layout.ports)
            if {r["port"] for r in vault.data["rules"].values()}-set(ports):
                raise HTTPException(409,"Сначала удали правила с портов, которые хочешь убрать")
            bindings=port_config.canonical_bindings(ports,layout.bindings)
            if not layout.confirm_external and any(address!=port_config.LOCAL for address in bindings.values()):
                _, previous=port_config.desired(PORT_SETTINGS,PORTS,ACTIVE_BINDINGS)
                if any(address!=port_config.LOCAL and address!=previous.get(p,port_config.LOCAL)
                       for p,address in bindings.items()):
                    raise HTTPException(409,"Подтверди доступ к выбранным портам с других устройств")
            await asyncio.to_thread(port_config.save,PORT_SETTINGS,ports,PORTS,bindings,ACTIVE_BINDINGS)
        except ValueError as error:
            raise HTTPException(400,str(error))
        except OSError:
            raise HTTPException(409,"Каталог настроек портов недоступен")
    return {"ok":True}


@app.post("/api/unlock")
async def unlock(details: Secret, request: Request, response: Response):
    global session, next_attempt
    async with mutex:
        if authorized(request): return {"ok":True}
        if time.monotonic()<next_attempt:
            raise HTTPException(429,"Повтори через пару секунд")
        next_attempt=time.monotonic()+2
        try:
            await asyncio.to_thread(vault.unlock,details.password,details.create)
            await apply_rules()
        except InvalidTag:
            raise HTTPException(401,"Неверный мастер-пароль")
        except ValueError as exc:
            raise HTTPException(400,str(exc))
        except OSError:
            vault.lock()
            await apply_rules()
            raise HTTPException(409,"Не удалось открыть хранилище или запустить правила")
        session=secrets.token_urlsafe(48)
        response.set_cookie("quiet-port-session",session,httponly=True,samesite="strict",path="/")
    return {"ok":True}


def validate_backup(data):
    if not isinstance(data, dict) or set(data) != {"profiles", "rules"}:
        raise ValueError()
    profiles, rules = data["profiles"], data["rules"]
    if not isinstance(profiles, dict) or not isinstance(rules, dict) or len(rules) > 2*port_config.MAX_PORTS:
        raise ValueError()
    used = set()
    for key, raw in profiles.items():
        if str(uuid.UUID(key)) != key:
            raise ValueError()
        p = Profile.model_validate(raw)
        if raw != p.model_dump():
            raise ValueError()
        normalize(p.config)
        quoted(p.username)
        quoted(p.password)
    for key, raw in rules.items():
        if str(uuid.UUID(key)) != key:
            raise ValueError()
        rule = Rule.model_validate({k: v for k, v in raw.items() if k != 'id'})
        if {"protocol":"tcp", **raw} != {"id":key, **rule.model_dump()}:
            raise ValueError()
        pair=(rule.protocol,rule.port)
        if pair in used or rule.route != "direct" and rule.route not in profiles:
            raise ValueError()
        target_ipv4(rule.target)
        used.add(pair)


@app.post("/api/export")
async def export_backup(request: Request, details: Secret):
    global next_attempt
    async with mutex:
        require(request)
        if time.monotonic()<next_attempt:
            raise HTTPException(429,"Повтори через пару секунд")
        next_attempt=time.monotonic()+2
        if not await asyncio.to_thread(vault.verify_password, details.password):
            raise HTTPException(401,"Неверный мастер-пароль")
        try:
            archive = await asyncio.to_thread(export_zip, vault.path.read_bytes(), details.password)
        except (OSError, ValueError):
            raise HTTPException(409,"Не удалось экспортировать хранилище")
    return Response(archive, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="quiet-port-backup-{date.today().isoformat()}.zip"'
    })


@app.post("/api/import")
async def import_backup(request: Request, details: ImportRequest, response: Response):
    global session, next_attempt
    async with mutex:
        if vault.path.exists():
            raise HTTPException(409,"Импорт доступен только при первом запуске")
        if time.monotonic()<next_attempt:
            raise HTTPException(429,"Повтори через пару секунд")
        next_attempt=time.monotonic()+2
        try:
            data = base64.b64decode(details.archive, validate=True)
            raw = await asyncio.to_thread(read_zip, data, details.password)
            await asyncio.to_thread(vault.restore, raw, details.password, validate_backup)
        except (binascii.Error, InvalidTag, ValueError, ValidationError, TypeError, UnicodeError):
            raise HTTPException(400,"Неверный мастер-пароль, повреждённый или несовместимый архив")
        except OSError:
            raise HTTPException(409,"Нет доступа к хранилищу")
        try:
            await apply_rules()
        except OSError:
            vault.lock()
            await apply_rules()
            raise HTTPException(409,"Архив сохранён, но порты не запустились. Войди повторно")
        session=secrets.token_urlsafe(48)
        response.set_cookie("quiet-port-session", session, httponly=True, samesite="strict", path="/")
    return {"ok": True}


@app.post("/api/lock")
async def lock(request: Request,response: Response):
    global session
    async with mutex:
        require(request)
        session=None
        vault.lock()
        await apply_rules()
        await vpn.stop()
        response.delete_cookie("quiet-port-session")
    return {"ok":True}


@app.post("/api/profiles")
async def create_profile(request: Request, details: Profile):
    async with mutex:
        require(request)
        try:
            normalize(details.config)
            quoted(details.username)
            quoted(details.password)
        except ValueError as exc: raise HTTPException(400,str(exc))
        key=str(uuid.uuid4())
        vault.data["profiles"][key]=details.model_dump()
        vault.save()
    return {"id":key}


@app.post("/api/profiles/{key}/delete")
async def delete_profile(request: Request,key: str):
    async with mutex:
        require(request)
        if key not in vault.data["profiles"]: raise HTTPException(404)
        if any(r["route"]==key for r in vault.data["rules"].values()):
            raise HTTPException(409,"Сначала удали правила, использующие этот профиль")
        if vpn.profile==key: await vpn.stop()
        vault.data["profiles"].pop(key)
        vault.save()
    return {"ok":True}


@app.post("/api/profiles/{key}/connect")
async def connect(request: Request,key: str):
    async with mutex:
        require(request)
        p=vault.data["profiles"].get(key)
        if not p: raise HTTPException(404)
        try: await vpn.start(key,p)
        except ValueError as exc: raise HTTPException(400,str(exc))
    return {"ok":True}


@app.post("/api/vpn/disconnect")
async def disconnect(request: Request):
    async with mutex:
        require(request)
        await vpn.stop()
    return {"ok":True}


@app.post("/api/vpn/otp")
async def otp(request: Request,details: Code):
    async with mutex:
        require(request)
        try: await vpn.otp(details.code)
        except (ValueError,OSError): raise HTTPException(409,"Запрос кода уже недействителен")
    return {"ok":True}


def target_ipv4(value):
    dest=ipaddress.IPv4Address(value)
    if dest.is_unspecified or dest.is_multicast or dest.is_loopback or dest.is_link_local or dest.is_reserved:
        raise ValueError()
    return dest


@app.post("/api/rules")
async def new_rule(request: Request,rule: Rule):
    return await save_rule(request,str(uuid.uuid4()),rule,True)


@app.post("/api/rules/{key}")
async def edit_rule(request: Request,key: str,rule: Rule):
    return await save_rule(request, key, rule, False)


async def save_rule(request: Request,key: str,rule: Rule,new: bool):
    async with mutex:
        require(request)
        try:
            target_ipv4(rule.target)
        except ValueError: raise HTTPException(400,"Укажи обычный IPv4-адрес назначения")
        if rule.route!="direct" and rule.route not in vault.data["profiles"]:
            raise HTTPException(404,"Профиль VPN не найден")
        rules=vault.data["rules"]
        old=rules.get(key)
        if rule.port not in PORTS and (rule.enabled or not old or old["port"]!=rule.port):
            raise HTTPException(409,"Сначала опубликуй этот порт через Docker Compose")
        if not (new and old is None or not new and old is not None):
            raise HTTPException(404)
        if any(k!=key and rule_key(r)==(rule.protocol,rule.port) for k,r in rules.items()):
            raise HTTPException(409,"Этот локальный порт уже занят для выбранного протокола")
        rules[key]={"id":key,**rule.model_dump()}
        try:
            await apply_rules()
            vault.save()
        except OSError:
            if old is None: rules.pop(key)
            else: rules[key]=old
            await apply_rules()
            raise HTTPException(409,"Не удалось применить правило")
    return {"id":key}


@app.post("/api/rules/{key}/delete")
async def delete_rule(request: Request,key: str):
    async with mutex:
        require(request)
        if key not in vault.data["rules"]: raise HTTPException(404)
        vault.data["rules"].pop(key)
        await apply_rules()
        vault.save()
    return {"ok":True}
