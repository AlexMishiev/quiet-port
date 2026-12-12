from fastapi import APIRouter, HTTPException, Request, Response
import asyncio
import base64
import binascii
from datetime import date

from cryptography.exceptions import InvalidTag
from pydantic import ValidationError

from ..storage.backup import export_zip, read_zip
from .schemas import ImportRequest, Secret, validate_backup
from .state import apply_rules, mutex, owner, vault, vpn

router = APIRouter()


@router.post("/api/unlock")
async def unlock(details: Secret, request: Request, response: Response):
    async with mutex:
        if owner.authorized(request): return {"ok":True}
        owner.throttle()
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
        owner.open(response)
    return {"ok":True}


@router.post("/api/export")
async def export_backup(request: Request, details: Secret):
    async with mutex:
        owner.require(request)
        owner.throttle()
        if not await asyncio.to_thread(vault.verify_password, details.password):
            raise HTTPException(401,"Неверный мастер-пароль")
        try:
            archive = await asyncio.to_thread(export_zip, vault.path.read_bytes(), details.password)
        except (OSError, ValueError):
            raise HTTPException(409,"Не удалось экспортировать хранилище")
    return Response(archive, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="quiet-port-backup-{date.today().isoformat()}.zip"'
    })


@router.post("/api/import")
async def import_backup(request: Request, details: ImportRequest, response: Response):
    async with mutex:
        if vault.path.exists():
            raise HTTPException(409,"Импорт доступен только при первом запуске")
        owner.throttle()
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
        owner.open(response)
    return {"ok": True}


@router.post("/api/lock")
async def lock(request: Request,response: Response):
    async with mutex:
        owner.require(request)
        owner.close(response)
        vault.lock()
        await apply_rules()
        await vpn.stop()
    return {"ok":True}
