"""Offline tests: al DNS-trafik mockes; rigtige sockets blokeres."""

from __future__ import annotations

import socket
import struct
from collections.abc import Callable

import pytest

from winegresscheck import dns_check
from winegresscheck.dns_check import (
    DnsError,
    DnsStatus,
    build_query,
    check_dns,
    parse_response,
    query_resolver,
)
from winegresscheck.policy import Policy, TargetNotAllowed

RESOLVER = "10.0.0.53"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("netværkskald i test")

    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(socket, "socket", boom)


def _policy(ports: list[int] | None = None) -> Policy:
    return Policy(
        allowed_networks=["10.0.0.53/32"],
        allowed_domains=["dns.test", "*.corp.test"],
        allowed_ports=ports or [53, 443],
        timeout_seconds=1.0,
    )


def _sys(ips: tuple[str, ...] | Exception) -> Callable[[str, float], tuple[str, ...]]:
    def fake(_domain: str, _timeout: float) -> tuple[str, ...]:
        if isinstance(ips, Exception):
            raise ips
        return ips

    return fake


def _res(ips: tuple[str, ...] | Exception) -> Callable[[str, str, float], tuple[str, ...]]:
    def fake(_resolver: str, _domain: str, _timeout: float) -> tuple[str, ...]:
        if isinstance(ips, Exception):
            raise ips
        return ips

    return fake


def _answer(qid: int, rcode: int = 0, records: list[tuple[int, bytes]] | None = None) -> bytes:
    records = records or []
    q = build_query("dns.test", 1, qid)[12:]
    out = struct.pack("!HHHHHH", qid, 0x8180 | rcode, 1, len(records), 0, 0) + q
    for rtype, rdata in records:
        out += b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, 60, len(rdata)) + rdata
    return out


# --- guard ----------------------------------------------------------------


@pytest.mark.parametrize("domain", ["evil.test", "10.0.0.53", "*.corp.test", ""])
def test_guard_rejects(domain: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dns_check, "resolve_system", _sys(AssertionError("må ikke kaldes")))
    with pytest.raises(TargetNotAllowed):
        check_dns(_policy(), domain)


def test_guard_rejects_unlisted_resolver() -> None:
    with pytest.raises(TargetNotAllowed):
        check_dns(_policy(), "dns.test", resolver="8.8.8.8")


def test_guard_rejects_resolver_when_port_53_not_allowed() -> None:
    with pytest.raises(TargetNotAllowed):
        check_dns(_policy([443]), "dns.test", resolver=RESOLVER)


def test_guard_rejects_domain_as_resolver() -> None:
    with pytest.raises(TargetNotAllowed):
        check_dns(_policy(), "dns.test", resolver="dns.test")


# --- statusser ------------------------------------------------------------


def test_ok_system_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dns_check, "resolve_system", _sys(("10.1.1.1",)))
    r = check_dns(_policy(), "DNS.test.")
    assert r.status is DnsStatus.OK
    assert r.domain == "dns.test"
    assert r.system_ips == ("10.1.1.1",)


def test_ok_wildcard_subdomain_with_resolver(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dns_check, "resolve_system", _sys(("10.1.1.1", "10.1.1.2")))
    monkeypatch.setattr(dns_check, "query_resolver", _res(("10.1.1.2",)))
    r = check_dns(_policy(), "a.corp.test", resolver=RESOLVER)
    assert r.status is DnsStatus.OK
    assert r.resolver == RESOLVER


def test_fallback_on_resolver_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dns_check, "resolve_system", _sys(("10.1.1.1",)))
    monkeypatch.setattr(dns_check, "query_resolver", _res(TimeoutError()))
    r = check_dns(_policy(), "dns.test", resolver=RESOLVER)
    assert r.status is DnsStatus.FALLBACK


def test_fallback_on_resolver_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dns_check, "resolve_system", _sys(("10.1.1.1",)))
    monkeypatch.setattr(dns_check, "query_resolver", _res(ConnectionResetError()))
    r = check_dns(_policy(), "dns.test", resolver=RESOLVER)
    assert r.status is DnsStatus.FALLBACK


def test_timeout_when_both_silent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dns_check, "resolve_system", _sys(()))
    monkeypatch.setattr(dns_check, "query_resolver", _res(TimeoutError()))
    r = check_dns(_policy(), "dns.test", resolver=RESOLVER)
    assert r.status is DnsStatus.TIMEOUT


def test_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dns_check, "resolve_system", _sys(("203.0.113.9",)))
    monkeypatch.setattr(dns_check, "query_resolver", _res(("10.1.1.1",)))
    r = check_dns(_policy(), "dns.test", resolver=RESOLVER)
    assert r.status is DnsStatus.MISMATCH


def test_unexpected_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dns_check, "resolve_system", _sys(("10.1.1.1", "203.0.113.9")))
    r = check_dns(_policy(), "dns.test", expected_ips=["10.1.1.1"])
    assert r.status is DnsStatus.UNEXPECTED
    assert "203.0.113.9" in r.detail


def test_system_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dns_check, "resolve_system", _sys(TimeoutError()))
    assert check_dns(_policy(), "dns.test").status is DnsStatus.TIMEOUT


def test_system_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dns_check, "resolve_system", _sys(socket.gaierror(11001, "nope")))
    assert check_dns(_policy(), "dns.test").status is DnsStatus.FAILED


def test_timeout_capped_by_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[float] = []

    def fake(_d: str, t: float) -> tuple[str, ...]:
        seen.append(t)
        return ("10.1.1.1",)

    monkeypatch.setattr(dns_check, "resolve_system", fake)
    check_dns(_policy(), "dns.test", timeout=30)
    assert seen == [1.0]


# --- resolve_system -------------------------------------------------------


def test_resolve_system_dedupes(monkeypatch: pytest.MonkeyPatch) -> None:
    infos = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.1.1", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.1.1", 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1%3", 0, 0, 3)),
    ]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: infos)
    assert dns_check.resolve_system("dns.test", 1.0) == ("10.1.1.1", "fe80::1")


# --- wire-format ----------------------------------------------------------


def test_build_query() -> None:
    q = build_query("dns.test", 1, 0x1234)
    assert q[:2] == b"\x12\x34"
    assert q[12:] == b"\x03dns\x04test\x00\x00\x01\x00\x01"


def test_parse_a_and_aaaa() -> None:
    data = _answer(7, records=[(1, bytes([10, 1, 1, 1])), (28, b"\x20\x01" + b"\x00" * 13 + b"\x01")])
    assert parse_response(data, 7) == ("10.1.1.1", "2001::1")


def test_parse_nxdomain_is_empty() -> None:
    assert parse_response(_answer(7, rcode=3), 7) == ()


@pytest.mark.parametrize(
    "data",
    [b"\x00" * 5, _answer(8), _answer(7, rcode=2), _answer(7, records=[(1, b"\x0a")])[:-2]],
)
def test_parse_rejects_bad(data: bytes) -> None:
    with pytest.raises(DnsError):
        parse_response(data, 7)


def test_parse_rejects_query_packet() -> None:
    with pytest.raises(DnsError):
        parse_response(build_query("dns.test", 1, 7), 7)


class _FakeSock:
    def __init__(self, reply: Callable[[bytes], bytes]) -> None:
        self.reply = reply
        self.sent: list[bytes] = []
        self.addr: tuple[str, int] | None = None

    def __enter__(self) -> _FakeSock:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def connect(self, addr: tuple[str, int]) -> None:
        self.addr = addr

    def settimeout(self, _t: float) -> None:
        pass

    def send(self, data: bytes) -> int:
        self.sent.append(data)
        return len(data)

    def recv(self, _n: int) -> bytes:
        return self.reply(self.sent[-1])


def test_query_resolver_with_fake_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    def reply(q: bytes) -> bytes:
        qid = struct.unpack("!H", q[:2])[0]
        qtype = struct.unpack("!H", q[-4:-2])[0]
        rec = (1, bytes([10, 1, 1, 1])) if qtype == 1 else None
        return _answer(qid, records=[rec] if rec else [])

    fake = _FakeSock(reply)
    monkeypatch.setattr(socket, "socket", lambda *a, **k: fake)
    assert query_resolver(RESOLVER, "dns.test", 1.0) == ("10.1.1.1",)
    assert fake.addr == (RESOLVER, 53)
    assert len(fake.sent) == 2


def test_query_resolver_wrong_id(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeSock(lambda q: _answer((struct.unpack("!H", q[:2])[0] + 1) & 0xFFFF))
    monkeypatch.setattr(socket, "socket", lambda *a, **k: fake)
    with pytest.raises(DnsError):
        query_resolver(RESOLVER, "dns.test", 1.0)
