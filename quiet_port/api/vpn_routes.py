from fastapi import APIRouter, HTTPException, Request, Response
import uuid

from ..networking.vpn import profile_config
from .schemas import Code, Profile, ProfileEdit
from .state import mutex, owner, signal_update, vault, vpn

router = APIRouter()


@router.post("/api/profiles")
async def create_profile(request: Request, details: Profile):
    async with mutex:
        owner.require(request)
        try:
            profile_config(details.config,details.username,details.password,details.certificate_sha256)
        except ValueError as exc: raise HTTPException(400,str(exc))
        key=str(uuid.uuid4())
        vault.data["profiles"][key]=details.stored()
        vault.save()
        signal_update()
    return {"id":key}


def require_editable(key: str):
    if vpn.profile == key and vpn.state in {"connecting", "otp", "online"}:
        raise HTTPException(409, "Сначала отключи VPN этого профиля")


@router.get("/api/profiles/{key}/edit")
async def profile_for_edit(request: Request, response: Response, key: str):
    async with mutex:
        owner.require(request)
        profile = vault.data["profiles"].get(key)
        if profile is None:
            raise HTTPException(404)
        require_editable(key)
        response.headers["Cache-Control"] = "no-store"
        return {"name": profile["name"], "username": profile.get("username", ""),
                "has_password": bool(profile.get("password"))}


@router.post("/api/profiles/{key}/edit")
async def edit_profile(request: Request, key: str, details: ProfileEdit):
    async with mutex:
        owner.require(request)
        profiles = vault.data["profiles"]
        previous = profiles.get(key)
        if previous is None:
            raise HTTPException(404)
        require_editable(key)
        config = previous["config"] if details.config is None else details.config
        config_changed = config != previous["config"]
        if (details.username and details.password is None
                and (config_changed or details.username != previous.get("username", ""))):
            raise HTTPException(400, "При замене профиля или логина введи пароль заново")
        password = ((previous.get("password", "") if details.password is None else details.password)
                    if details.username else "")
        if details.password and not details.username:
            raise HTTPException(400, "Для нового пароля укажи логин")
        pin = "" if config_changed else previous.get("certificate_sha256", "")
        try:
            profile = Profile(name=details.name, username=details.username, password=password,
                              config=config, certificate_sha256=pin)
            profile_config(profile.config, profile.username, profile.password, profile.certificate_sha256)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        profiles[key] = profile.stored()
        try:
            vault.save()
        except OSError:
            profiles[key] = previous
            raise
        signal_update()
    return {"id": key}


@router.post("/api/profiles/{key}/delete")
async def delete_profile(request: Request,key: str):
    async with mutex:
        owner.require(request)
        if key not in vault.data["profiles"]: raise HTTPException(404)
        if any(r["route"]==key for r in vault.data["rules"].values()):
            raise HTTPException(409,"Сначала удали правила, использующие этот профиль")
        if vpn.profile==key: await vpn.stop()
        vault.data["profiles"].pop(key)
        vault.save()
        signal_update()
    return {"ok":True}


@router.post("/api/profiles/{key}/connect")
async def connect(request: Request,key: str):
    async with mutex:
        owner.require(request)
        p=vault.data["profiles"].get(key)
        if not p: raise HTTPException(404)
        try: await vpn.start(key,p)
        except ValueError as exc: raise HTTPException(400,str(exc))
    return {"ok":True}


@router.post("/api/vpn/disconnect")
async def disconnect(request: Request):
    async with mutex:
        owner.require(request)
        await vpn.stop()
    return {"ok":True}


@router.post("/api/vpn/otp")
async def otp(request: Request,details: Code):
    async with mutex:
        owner.require(request)
        try: await vpn.otp(details.code)
        except (ValueError,OSError): raise HTTPException(409,"Запрос кода уже недействителен")
    return {"ok":True}
