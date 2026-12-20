"""TCP/UDP egress-prober med kort timeout.

Hvert mål sendes først gennem `policy.check_target`; afvises det, kastes
`TargetNotAllowed`, før der oprettes nogen socket.
"""

from __future__ import annotations

import socket
import time
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

from .i18n import t
from .policy import Policy, Target, check_target

Protocol = Literal["tcp", "udp"]


class ProbeStatus(StrEnum):
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    TIMEOUT = "timeout"


@dataclass(frozen=True)
class ProbeResult:
    host: str
    port: int
    protocol: Protocol
    status: ProbeStatus
    detail: str
    elapsed_ms: float


def _timeout(policy: Policy, timeout: float | None) -> float:
    if timeout is None:
        return policy.timeout_seconds
    if timeout <= 0:
        raise ValueError(t("probe.timeout"))
    return min(timeout, policy.timeout_seconds)


def _address(target: Target) -> str:
    return str(target.ip) if target.ip is not None else target.host


def _result(
    target: Target, proto: Protocol, status: ProbeStatus, detail: str, start: float
) -> ProbeResult:
    elapsed = (time.perf_counter() - start) * 1000
    return ProbeResult(target.host, target.port, proto, status, detail, round(elapsed, 1))


def probe_tcp(
    policy: Policy, host: str, port: int, timeout: float | None = None
) -> ProbeResult:
    """Forsøg TCP-connect. allowed=handshake ok, blocked=afvist/fejl, timeout=intet svar."""
    target = check_target(policy, host, port)
    wait = _timeout(policy, timeout)
    start = time.perf_counter()
    try:
        with socket.create_connection((_address(target), target.port), timeout=wait):
            pass
    except TimeoutError:
        return _result(target, "tcp", ProbeStatus.TIMEOUT, t("probe.no_reply"), start)
    except ConnectionRefusedError:
        return _result(target, "tcp", ProbeStatus.BLOCKED, t("probe.refused"), start)
    except PermissionError:
        return _result(target, "tcp", ProbeStatus.BLOCKED, t("probe.local_denied"), start)
    except socket.gaierror as exc:
        return _result(target, "tcp", ProbeStatus.BLOCKED, f"dns: {exc.strerror}", start)
    except OSError as exc:
        return _result(target, "tcp", ProbeStatus.BLOCKED, f"oserror: {exc.errno}", start)
    return _result(target, "tcp", ProbeStatus.ALLOWED, t("probe.connected"), start)


def probe_udp(
    policy: Policy,
    host: str,
    port: int,
    timeout: float | None = None,
    payload: bytes = b"\x00",
) -> ProbeResult:
    """Send ét datagram og vent på svar.

    allowed=svar modtaget, blocked=ICMP unreachable/lokal afvisning,
    timeout=intet svar (UDP kan ikke skelne stille drop fra stille modtager).
    """
    target = check_target(policy, host, port)
    wait = _timeout(policy, timeout)
    start = time.perf_counter()
    try:
        infos = socket.getaddrinfo(
            _address(target), target.port, type=socket.SOCK_DGRAM, proto=socket.IPPROTO_UDP
        )
    except socket.gaierror as exc:
        return _result(target, "udp", ProbeStatus.BLOCKED, f"dns: {exc.strerror}", start)
    family, socktype, proto, _, sockaddr = infos[0]
    try:
        with socket.socket(family, socktype, proto) as sock:
            sock.settimeout(wait)
            sock.connect(sockaddr)
            sock.send(payload)
            sock.recv(512)
    except TimeoutError:
        return _result(target, "udp", ProbeStatus.TIMEOUT, t("probe.no_reply"), start)
    except (ConnectionResetError, ConnectionRefusedError):
        return _result(target, "udp", ProbeStatus.BLOCKED, t("probe.unreachable"), start)
    except PermissionError:
        return _result(target, "udp", ProbeStatus.BLOCKED, t("probe.local_denied"), start)
    except OSError as exc:
        return _result(target, "udp", ProbeStatus.BLOCKED, f"oserror: {exc.errno}", start)
    return _result(target, "udp", ProbeStatus.ALLOWED, t("probe.reply"), start)


def probe(
    policy: Policy, host: str, port: int, protocol: Protocol, timeout: float | None = None
) -> ProbeResult:
    if protocol == "tcp":
        return probe_tcp(policy, host, port, timeout)
    if protocol == "udp":
        return probe_udp(policy, host, port, timeout)
    raise ValueError(t("probe.protocol", protocol=protocol))
