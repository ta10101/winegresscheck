"""DNS-opslag for tilladte domæner og detektion af resolver-fallback.

Domæne og (valgfri) forventet resolver sendes gennem `policy.check_target`,
før der sendes nogen pakke. Sammenligner systemets resolver
(`getaddrinfo`) med et direkte UDP-opslag mod den forventede resolver:

- fallback: forventet resolver svarer ikke, men systemet opløser alligevel
  (=> en anden resolver blev brugt).
- mismatch: begge svarer, men uden fælles IP'er.
- unexpected: svar uden for `expected_ips`.

Kun stdlib; ingen nye dependencies.
"""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from enum import StrEnum

from .i18n import t
from .policy import Policy, TargetNotAllowed, check_target
from .probes import _timeout

DNS_PORT = 53
QTYPE_A = 1
QTYPE_AAAA = 28


class DnsStatus(StrEnum):
    OK = "ok"
    MISMATCH = "mismatch"
    FALLBACK = "fallback"
    UNEXPECTED = "unexpected"
    FAILED = "failed"
    TIMEOUT = "timeout"


class DnsError(Exception):
    """Ugyldigt eller fejlende DNS-svar."""


@dataclass(frozen=True)
class DnsResult:
    domain: str
    resolver: str | None
    status: DnsStatus
    system_ips: tuple[str, ...]
    resolver_ips: tuple[str, ...]
    detail: str
    elapsed_ms: float


# --- wire-format (RFC 1035, minimalt) -------------------------------------


def build_query(domain: str, qtype: int, qid: int) -> bytes:
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD=1
    qname = b"".join(
        bytes([len(lbl)]) + lbl for lbl in (p.encode("idna") for p in domain.split("."))
    )
    return header + qname + b"\x00" + struct.pack("!HH", qtype, 1)


def _skip_name(data: bytes, pos: int) -> int:
    hops = 0
    while True:
        if pos >= len(data):
            raise DnsError(t("dns.truncated_name"))
        length = data[pos]
        if length & 0xC0 == 0xC0:  # komprimeringspointer
            return pos + 2
        if length == 0:
            return pos + 1
        pos += 1 + length
        hops += 1
        if hops > 127:
            raise DnsError(t("dns.name_too_long"))


def parse_response(data: bytes, qid: int) -> tuple[str, ...]:
    """Returnér A/AAAA-adresser; tom tuple ved NXDOMAIN."""
    if len(data) < 12:
        raise DnsError(t("dns.short_reply"))
    rid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", data[:12])
    if rid != qid:
        raise DnsError(t("dns.bad_txid"))
    if not flags & 0x8000:
        raise DnsError(t("dns.not_reply"))
    rcode = flags & 0x000F
    if rcode == 3:
        return ()
    if rcode != 0:
        raise DnsError(f"rcode {rcode}")
    pos = 12
    for _ in range(qd):
        pos = _skip_name(data, pos) + 4
    ips: list[str] = []
    for _ in range(an):
        pos = _skip_name(data, pos)
        if pos + 10 > len(data):
            raise DnsError(t("dns.truncated_record"))
        rtype, _, _, rdlen = struct.unpack("!HHIH", data[pos : pos + 10])
        pos += 10
        rdata = data[pos : pos + rdlen]
        if len(rdata) != rdlen:
            raise DnsError(t("dns.truncated_rdata"))
        if rtype == QTYPE_A and rdlen == 4:
            ips.append(str(ipaddress.IPv4Address(rdata)))
        elif rtype == QTYPE_AAAA and rdlen == 16:
            ips.append(str(ipaddress.IPv6Address(rdata)))
        pos += rdlen
    return tuple(ips)


# --- netværk (mockes i tests) ---------------------------------------------


def query_resolver(resolver: str, domain: str, timeout: float) -> tuple[str, ...]:
    """Direkte A+AAAA-opslag via UDP mod én resolver. Kaster TimeoutError/OSError/DnsError."""
    family = socket.AF_INET6 if ipaddress.ip_address(resolver).version == 6 else socket.AF_INET
    ips: list[str] = []
    deadline = time.monotonic() + timeout
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.connect((resolver, DNS_PORT))  # svar fra andre afsendere filtreres af OS
        for qtype in (QTYPE_A, QTYPE_AAAA):
            qid = secrets.randbits(16)
            sock.settimeout(max(deadline - time.monotonic(), 0.001))
            sock.send(build_query(domain, qtype, qid))
            ips.extend(parse_response(sock.recv(4096), qid))
    return tuple(dict.fromkeys(ips))


def resolve_system(domain: str, timeout: float) -> tuple[str, ...]:
    """Opslag via OS-resolver med hård timeout. Kaster TimeoutError/socket.gaierror."""
    pool = ThreadPoolExecutor(max_workers=1)
    try:
        fut = pool.submit(socket.getaddrinfo, domain, None, type=socket.SOCK_STREAM)
        infos = fut.result(timeout=timeout)
    except FutureTimeout as exc:
        raise TimeoutError("system-resolver timeout") from exc
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return tuple(dict.fromkeys(str(info[4][0]).split("%")[0] for info in infos))


# --- check ----------------------------------------------------------------


def _guard(
    policy: Policy, domain: str, resolver: str | None, port: int | None
) -> tuple[str, str | None]:
    if "*" in domain:
        raise TargetNotAllowed(t("dns.wildcard"))
    use_port = port if port is not None else policy.allowed_ports[0]
    target = check_target(policy, domain, use_port)
    if target.ip is not None:
        raise TargetNotAllowed(t("dns.needs_domain"))
    res_ip: str | None = None
    if resolver is not None:
        res = check_target(policy, resolver, DNS_PORT)
        if res.ip is None:
            raise TargetNotAllowed(t("dns.resolver_ip"))
        res_ip = str(res.ip)
    return target.host, res_ip


def check_dns(
    policy: Policy,
    domain: str,
    *,
    resolver: str | None = None,
    expected_ips: list[str] | None = None,
    timeout: float | None = None,
    port: int | None = None,
) -> DnsResult:
    """Slå `domain` op og vurdér svaret.

    `resolver`: forventet DNS-server (IP; skal være i allowlist og port 53 tilladt).
    `expected_ips`: hvis givet, er alle andre svar `unexpected`.
    `port`: porten domænet valideres mod i policyen (default: første tilladte).
    """
    name, res_ip = _guard(policy, domain, resolver, port)
    wait = _timeout(policy, timeout)
    expected = {str(ipaddress.ip_address(ip)) for ip in expected_ips} if expected_ips else None
    start = time.perf_counter()

    def done(status: DnsStatus, detail: str, sys_ips=(), res_ips=()) -> DnsResult:
        elapsed = round((time.perf_counter() - start) * 1000, 1)
        return DnsResult(name, res_ip, status, tuple(sys_ips), tuple(res_ips), detail, elapsed)

    try:
        sys_ips = resolve_system(name, wait)
    except TimeoutError:
        return done(DnsStatus.TIMEOUT, t("dns.sys_no_answer"))
    except socket.gaierror as exc:
        return done(DnsStatus.FAILED, f"system: {exc.strerror}")

    res_ips: tuple[str, ...] = ()
    if res_ip is not None:
        try:
            res_ips = query_resolver(res_ip, name, wait)
        except TimeoutError:
            if sys_ips:
                return done(
                    DnsStatus.FALLBACK, t("dns.no_answer_fallback", res_ip=res_ip), sys_ips
                )
            return done(DnsStatus.TIMEOUT, t("dns.no_answer", res_ip=res_ip), sys_ips)
        except (OSError, DnsError) as exc:
            if sys_ips:
                return done(
                    DnsStatus.FALLBACK, t("dns.failed_fallback", res_ip=res_ip, exc=exc), sys_ips
                )
            return done(DnsStatus.FAILED, f"{res_ip}: {exc}", sys_ips)

    observed = set(sys_ips) | set(res_ips)
    if expected is not None and not observed <= expected:
        extra = ", ".join(sorted(observed - expected))
        return done(DnsStatus.UNEXPECTED, t("dns.unexpected", extra=extra), sys_ips, res_ips)
    if res_ip is not None and sys_ips and res_ips and not set(sys_ips) & set(res_ips):
        return done(DnsStatus.MISMATCH, t("dns.mismatch"), sys_ips, res_ips)
    if not sys_ips:
        return done(DnsStatus.FAILED, t("dns.no_addresses"), sys_ips, res_ips)
    return done(DnsStatus.OK, t("dns.ok", n=len(sys_ips)), sys_ips, res_ips)
