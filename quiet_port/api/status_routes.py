from fastapi import APIRouter, HTTPException, Request
import asyncio
import json
import os

from fastapi.responses import StreamingResponse

from ..deployment import ports as port_config
from ..deployment.standalone import powershell_command
from ..networking.forwarder import rule_key
from . import state
from .state import ACTIVE_BINDINGS, PORTS, PORT_SETTINGS, STANDALONE, owner, vault, vpn

router = APIRouter()


def snapshot(request):
    base={"initialized":vault.path.exists(),"unlocked":bool(owner.authorized(request))}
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


@router.get("/api/status")
async def status(request: Request):
    return snapshot(request)


@router.get("/api/events")
async def events(request: Request):
    origin=request.headers.get("origin")
    if (origin and origin!="http://"+request.headers.get("host","")) or request.headers.get("sec-fetch-site")=="cross-site":
        raise HTTPException(403,"Недопустимый источник запроса")

    async def stream():
        last=None
        yield "retry: 1600\n\n"
        while True:
            change=state.update_event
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
