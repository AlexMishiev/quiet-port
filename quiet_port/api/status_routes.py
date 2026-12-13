from fastapi import APIRouter, HTTPException, Request
import asyncio
from contextlib import asynccontextmanager, suppress
import json
import os
import socket

from fastapi.responses import StreamingResponse

from ..deployment import ports as port_config
from ..deployment.standalone import IMAGE, PROJECT, compose_command, powershell_command
from ..networking.forwarder import rule_key
from ..networking.traffic import Traffic
from . import state
from .state import ACTIVE_BINDINGS, PORTS, PORT_SETTINGS, STANDALONE, WEB_PORT, owner, vault, vpn

traffic = Traffic()


@asynccontextmanager
async def traffic_lifespan(_app):
    sampler = asyncio.create_task(traffic.monitor(vpn, lambda: state.update_event))
    try:
        yield
    finally:
        sampler.cancel()
        with suppress(asyncio.CancelledError):
            await sampler


router = APIRouter(lifespan=traffic_lifespan)


def snapshot(request):
    base={"initialized":vault.path.exists(),"unlocked":bool(owner.authorized(request)),
          "version":os.getenv("QUIET_PORT_VERSION","dev")}
    if base["unlocked"]:
        try:
            desired, desired_bindings=port_config.desired(PORT_SETTINGS,PORTS,ACTIVE_BINDINGS)
            settings_error=False
        except (OSError, ValueError):
            desired, desired_bindings=PORTS,ACTIVE_BINDINGS
            settings_error=True
        standalone_apply = compose_apply = None
        port_instance = os.getenv("QUIET_PORT_INSTANCE")
        legacy_standalone = STANDALONE and WEB_PORT == 18480 and str(PORT_SETTINGS) == "/data/port-settings"
        ports_configured = os.getenv("QUIET_PORT_ACTIVE_PORTS") is not None
        if not settings_error:
            try:
                if STANDALONE and (port_instance or legacy_standalone):
                    port_instance = port_instance or PROJECT
                    standalone_apply = powershell_command(
                        desired, desired_bindings, container_id=socket.gethostname(),
                        instance=port_instance, admin_port=WEB_PORT,
                        image=os.getenv("QUIET_PORT_IMAGE", IMAGE))
                elif not STANDALONE:
                    compose_apply = compose_command(socket.gethostname(), ports_configured)
            except ValueError:
                pass  # No unverified command is better than a guess.
        base.update({"vpn":{"state":vpn.state,"profile":vpn.profile},
          "ports":list(PORTS),"desired_ports":list(desired),"port_settings_error":settings_error,
          "port_bindings":ACTIVE_BINDINGS,"desired_bindings":desired_bindings,
          "ports_configured":ports_configured,"admin_port":WEB_PORT,"port_instance":port_instance,
          "project_dir":None if STANDALONE else os.getenv("QUIET_PORT_PROJECT_DIR") or None,
          "standalone":STANDALONE,
          "standalone_apply":standalone_apply,"compose_apply":compose_apply,
          "profiles":[{"id":k,"name":p["name"]} for k,p in vault.data["profiles"].items()],
          "rules":[{**r,"protocol":rule_key(r)[0]} for r in vault.data["rules"].values()]})
    return base


@router.get("/api/status")
async def status(request: Request):
    return snapshot(request)


@router.get("/api/vpn/traffic/events")
async def traffic_events(request: Request):
    origin = request.headers.get("origin")
    if (origin and origin != "http://" + request.headers.get("host", "")
            or request.headers.get("sec-fetch-site") == "cross-site"):
        raise HTTPException(403)
    owner.require(request)

    async def stream():
        previous = None
        yield "retry: 1500\n\n"
        while owner.authorized(request):
            update = traffic.changed
            sample = traffic.snapshot(vpn)
            if sample != previous:
                yield "event: traffic\ndata: " + json.dumps(sample, separators=(",", ":")) + "\n\n"
                previous = sample
            try:
                await asyncio.wait_for(update.wait(), 1)
            except TimeoutError:
                pass

    return StreamingResponse(stream(), media_type="text/event-stream", headers={
        "X-Accel-Buffering": "no", "Cache-Control": "no-store, no-transform"
    })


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
