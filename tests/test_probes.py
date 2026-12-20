"""Offline tests: kun 127.0.0.1 og mocks."""

from __future__ import annotations

import socket
import threading
from collections.abc import Iterator

import pytest

from winegresscheck import probes
from winegresscheck.policy import Policy, TargetNotAllowed
from winegresscheck.probes import ProbeStatus, probe, probe_tcp, probe_udp

LOOP = "127.0.0.1"


def _policy(*ports: int, timeout: float = 1.0) -> Policy:
    return Policy(
        allowed_networks=["127.0.0.1/32"],
        allowed_domains=["probe.test"],
        allowed_ports=list(ports),
        timeout_seconds=timeout,
    )


def _free_port(kind: int) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind((LOOP, 0))
        return s.getsockname()[1]


@pytest.fixture
def tcp_server() -> Iterator[int]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind((LOOP, 0))
    srv.listen(1)
    yield srv.getsockname()[1]
    srv.close()


@pytest.fixture
def udp_echo() -> Iterator[int]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind((LOOP, 0))
    srv.settimeout(2)

    def run() -> None:
        try:
            data, addr = srv.recvfrom(512)
            srv.sendto(data, addr)
        except OSError:
            pass

    t = threading.Thread(target=run, daemon=True)
    t.start()
    yield srv.getsockname()[1]
    t.join(3)
    srv.close()


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("netværkskald trods afvist mål")

    for name in ("create_connection", "socket", "getaddrinfo"):
        monkeypatch.setattr(probes.socket, name, boom)


# --- Guard ---------------------------------------------------------------


@pytest.mark.parametrize("fn", [probe_tcp, probe_udp])
@pytest.mark.parametrize(
    ("host", "port"),
    [("8.8.8.8", 53), ("127.0.0.2", 53), (LOOP, 54), ("evil.example", 53), ("", 53)],
)
def test_guard_blocks_before_socket(no_network: None, fn, host: str, port: int) -> None:
    with pytest.raises(TargetNotAllowed):
        fn(_policy(53), host, port)


def test_probe_rejects_unknown_protocol() -> None:
    with pytest.raises(ValueError):
        probe(_policy(53), LOOP, 53, "icmp")  # type: ignore[arg-type]


def test_timeout_capped_by_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, float] = {}

    def fake(addr: tuple[str, int], timeout: float) -> socket.socket:
        seen["t"] = timeout
        raise TimeoutError

    monkeypatch.setattr(probes.socket, "create_connection", fake)
    probe_tcp(_policy(80, timeout=0.5), LOOP, 80, timeout=9)
    assert seen["t"] == 0.5
    with pytest.raises(ValueError):
        probe_tcp(_policy(80), LOOP, 80, timeout=0)


# --- TCP -----------------------------------------------------------------


def test_tcp_allowed_localhost(tcp_server: int) -> None:
    r = probe_tcp(_policy(tcp_server), LOOP, tcp_server)
    assert (r.status, r.protocol, r.port) == (ProbeStatus.ALLOWED, "tcp", tcp_server)


def test_tcp_blocked_closed_port() -> None:
    # Windows retry'er SYN mod lukket localhost-port i ~2 s før RST.
    port = _free_port(socket.SOCK_STREAM)
    assert probe_tcp(_policy(port, timeout=5), LOOP, port).status is ProbeStatus.BLOCKED


@pytest.mark.parametrize(
    ("exc", "status"),
    [
        (TimeoutError(), ProbeStatus.TIMEOUT),
        (ConnectionRefusedError(), ProbeStatus.BLOCKED),
        (PermissionError(10013, "WSAEACCES"), ProbeStatus.BLOCKED),
        (socket.gaierror(11001, "host not found"), ProbeStatus.BLOCKED),
        (OSError(10065, "unreachable"), ProbeStatus.BLOCKED),
    ],
)
def test_tcp_error_mapping(monkeypatch: pytest.MonkeyPatch, exc: OSError, status) -> None:
    def fake(*_a: object, **_k: object) -> None:
        raise exc

    monkeypatch.setattr(probes.socket, "create_connection", fake)
    assert probe_tcp(_policy(443), "probe.test", 443).status is status


# --- UDP -----------------------------------------------------------------


def test_udp_allowed_echo(udp_echo: int) -> None:
    r = probe_udp(_policy(udp_echo), LOOP, udp_echo)
    assert (r.status, r.protocol) == (ProbeStatus.ALLOWED, "udp")


class _FakeUdp:
    def __init__(self, exc: OSError) -> None:
        self.exc = exc

    def __enter__(self) -> _FakeUdp:
        return self

    def __exit__(self, *_a: object) -> None:
        return None

    def settimeout(self, _t: float) -> None: ...
    def connect(self, _a: object) -> None: ...
    def send(self, _d: bytes) -> int:
        return 1

    def recv(self, _n: int) -> bytes:
        raise self.exc


@pytest.mark.parametrize(
    ("exc", "status"),
    [
        (TimeoutError(), ProbeStatus.TIMEOUT),
        (ConnectionResetError(10054, "WSAECONNRESET"), ProbeStatus.BLOCKED),
        (ConnectionRefusedError(), ProbeStatus.BLOCKED),
        (PermissionError(10013, "WSAEACCES"), ProbeStatus.BLOCKED),
    ],
)
def test_udp_error_mapping(monkeypatch: pytest.MonkeyPatch, exc: OSError, status) -> None:
    monkeypatch.setattr(probes.socket, "socket", lambda *_a: _FakeUdp(exc))
    assert probe_udp(_policy(53), LOOP, 53).status is status


def test_udp_dns_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_a: object, **_k: object) -> None:
        raise socket.gaierror(11001, "host not found")

    monkeypatch.setattr(probes.socket, "getaddrinfo", fail)
    r = probe_udp(_policy(53), "probe.test", 53)
    assert r.status is ProbeStatus.BLOCKED and r.detail.startswith("dns")
