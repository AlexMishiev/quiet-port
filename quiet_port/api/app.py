"""FastAPI composition and local-only administrative HTTP boundary."""
from contextlib import asynccontextmanager
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse

from ..storage.backup import MAX_BASE64
from . import ports_routes, status_routes, storage_routes, vpn_routes
from .state import WEB_PORT, apply_rules, signal_update, vault, vpn

STATIC = Path(__file__).resolve().parents[1] / "web"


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

@app.get("/health")
def health(): return {"ok":True}


@app.get("/")
def root(): return FileResponse(STATIC/"index.html")


@app.get("/assets/{name}")
def asset(name: str):
    if name not in {"ui.css","ui.js","help-vpn.gif","help-ports.gif","help-vpn.png","help-ports.png","favicon.svg"}: raise HTTPException(404)
    return FileResponse(STATIC/name)

for router in (status_routes.router, ports_routes.router, storage_routes.router, vpn_routes.router):
    app.include_router(router)
