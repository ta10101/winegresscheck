"""Policy-schema og hård allowlist-guard.

Alle mål afvises, medmindre både host og port står eksplicit i policyen.
Guarden laver aldrig DNS-opslag eller netværkskald.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .i18n import t

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# Bredeste tilladte offentlige net: forhindrer "0.0.0.0/0"-agtige allowlists.
MAX_PUBLIC_PREFIX = {4: 24, 6: 64}

_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_DOMAIN_RE = re.compile(rf"^(\*\.)?{_LABEL}(\.{_LABEL})*$")


class PolicyError(ValueError):
    """Policyen er ugyldig."""


class TargetNotAllowed(PermissionError):
    """Målet ligger uden for allowlisten."""


def _is_public(net: IPNetwork) -> bool:
    return net.is_global and not net.is_private


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed_networks: list[IPNetwork] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)
    allowed_ports: list[int] = Field(min_length=1)
    timeout_seconds: float = Field(default=2.0, gt=0, le=10)

    @field_validator("allowed_networks", mode="before")
    @classmethod
    def _parse_networks(cls, value: Any) -> list[IPNetwork]:
        if not isinstance(value, list):
            raise ValueError(t("policy.networks_list"))
        nets: list[IPNetwork] = []
        for raw in value:
            try:
                net = ipaddress.ip_network(str(raw), strict=True)
            except ValueError as exc:
                raise ValueError(t("policy.bad_cidr", raw=raw)) from exc
            if net.prefixlen == 0:
                raise ValueError(t("policy.too_broad", net=net))
            if _is_public(net) and net.prefixlen < MAX_PUBLIC_PREFIX[net.version]:
                raise ValueError(
                    t("policy.public_too_broad", net=net, prefix=MAX_PUBLIC_PREFIX[net.version])
                )
            nets.append(net)
        return nets

    @field_validator("allowed_domains")
    @classmethod
    def _check_domains(cls, value: list[str]) -> list[str]:
        out: list[str] = []
        for raw in value:
            dom = raw.strip().lower().rstrip(".")
            bad = not _DOMAIN_RE.fullmatch(dom) or dom.startswith("*.") and "." not in dom[2:]
            if bad or dom.rsplit(".", 1)[-1].isdigit():  # "443", "10.0.2.1" er ikke domæner
                raise ValueError(t("policy.bad_domain", raw=raw))
            out.append(dom)
        return out

    @field_validator("allowed_ports")
    @classmethod
    def _check_ports(cls, value: list[int]) -> list[int]:
        for port in value:
            if isinstance(port, bool) or not 1 <= port <= 65535:
                raise ValueError(t("policy.bad_port", port=port))
        return sorted(set(value))


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    ip: IPAddress | None  # None = domæne (opløses senere, ikke her)


def _domain_allowed(host: str, domains: list[str]) -> bool:
    for dom in domains:
        if dom.startswith("*."):
            if host.endswith(dom[1:]) and host != dom[2:]:
                return True
        elif host == dom:
            return True
    return False


def check_target(policy: Policy, host: str, port: int) -> Target:
    """Returnér et godkendt Target eller kast TargetNotAllowed."""
    if isinstance(port, bool) or not isinstance(port, int) or port not in policy.allowed_ports:
        raise TargetNotAllowed(t("guard.port", port=port))

    name = host.strip().lower().rstrip(".")
    if name.startswith("[") and name.endswith("]"):
        name = name[1:-1]
    if not name:
        raise TargetNotAllowed(t("guard.empty"))

    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        ip = None

    if ip is not None:
        if any(ip in net for net in policy.allowed_networks):
            return Target(host=name, port=port, ip=ip)
        raise TargetNotAllowed(t("guard.ip", ip=ip))

    if _domain_allowed(name, policy.allowed_domains):
        return Target(host=name, port=port, ip=None)
    raise TargetNotAllowed(t("guard.domain", name=name))


def load_policy(path: str | Path) -> Policy:
    """Indlæs og valider policy fra YAML (safe_load)."""
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise PolicyError(t("policy.read", exc=exc)) from exc
    if not isinstance(data, dict):
        raise PolicyError(t("policy.not_object"))
    try:
        return Policy.model_validate(data)
    except ValueError as exc:
        raise PolicyError(str(exc)) from exc
