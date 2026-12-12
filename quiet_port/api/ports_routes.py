from fastapi import APIRouter, HTTPException, Request
import asyncio
import uuid

from ..deployment import ports as port_config
from ..networking.forwarder import rule_key
from .schemas import PortLayout, Rule, target_ipv4
from .state import ACTIVE_BINDINGS, PORTS, PORT_SETTINGS, apply_rules, mutex, owner, vault

router = APIRouter()


@router.post("/api/ports")
async def save_ports(request: Request, layout: PortLayout):
    async with mutex:
        owner.require(request)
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


@router.post("/api/rules")
async def new_rule(request: Request,rule: Rule):
    return await save_rule(request,str(uuid.uuid4()),rule,True)


@router.post("/api/rules/{key}")
async def edit_rule(request: Request,key: str,rule: Rule):
    return await save_rule(request, key, rule, False)


async def save_rule(request: Request,key: str,rule: Rule,new: bool):
    async with mutex:
        owner.require(request)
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


@router.post("/api/rules/{key}/delete")
async def delete_rule(request: Request,key: str):
    async with mutex:
        owner.require(request)
        if key not in vault.data["rules"]: raise HTTPException(404)
        vault.data["rules"].pop(key)
        await apply_rules()
        vault.save()
    return {"ok":True}
