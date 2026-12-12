"""Validation for the JSON API and imported vault records."""
import ipaddress
import unicodedata
import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..deployment import ports as port_config
from ..networking.vpn import profile_config, quoted
from ..storage.backup import MAX_BASE64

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
    username: str = Field(default="",max_length=256)
    password: str = Field(default="",max_length=256)
    config: str = Field(min_length=1,max_length=196608)

    validate_name = field_validator("name")(clean_label)

    @field_validator("username", "password")
    @classmethod
    def credentials_are_single_line(cls, value):
        if value:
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

def target_ipv4(value):
    dest=ipaddress.IPv4Address(value)
    if dest.is_unspecified or dest.is_multicast or dest.is_loopback or dest.is_link_local or dest.is_reserved:
        raise ValueError()
    return dest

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
        profile_config(p.config,p.username,p.password)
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
