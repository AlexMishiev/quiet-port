from fastapi import APIRouter, HTTPException, Request
import uuid

from ..networking.vpn import profile_config
from .schemas import Code, Profile
from .state import mutex, owner, vault, vpn

router = APIRouter()


@router.post("/api/profiles")
async def create_profile(request: Request, details: Profile):
    async with mutex:
        owner.require(request)
        try:
            profile_config(details.config,details.username,details.password)
        except ValueError as exc: raise HTTPException(400,str(exc))
        key=str(uuid.uuid4())
        vault.data["profiles"][key]=details.model_dump()
        vault.save()
    return {"id":key}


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
