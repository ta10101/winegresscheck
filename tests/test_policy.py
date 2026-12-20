"""Offline tests for policy-schema og allowlist-guard."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from winegresscheck.policy import (  # noqa: E402
    Policy,
    PolicyError,
    TargetNotAllowed,
    check_target,
    load_policy,
)


@pytest.fixture
def policy() -> Policy:
    return Policy(
        allowed_networks=["127.0.0.1/32", "192.168.1.0/24", "::1/128"],
        allowed_domains=["localhost", "*.example.com"],
        allowed_ports=[80, 443],
        timeout_seconds=1.5,
    )


def test_example_policy_loads() -> None:
    p = load_policy(ROOT / "policy.example.yaml")
    assert 443 in p.allowed_ports
    assert p.timeout_seconds == 2.0


@pytest.mark.parametrize(
    ("host", "port"),
    [("127.0.0.1", 80), ("192.168.1.42", 443), ("[::1]", 80), ("LOCALHOST", 443), ("a.example.com", 80)],
)
def test_allowed_targets(policy: Policy, host: str, port: int) -> None:
    assert check_target(policy, host, port).port == port


@pytest.mark.parametrize(
    ("host", "port"),
    [
        ("8.8.8.8", 443),           # ukendt offentlig IP
        ("1.1.1.1", 80),
        ("192.168.2.1", 80),        # udenfor tilladt LAN
        ("10.0.0.1", 80),           # privat, men ikke listet
        ("evil.com", 443),
        ("example.com", 443),       # wildcard dækker ikke apex
        ("a.example.com.evil.com", 80),
        ("127.0.0.1", 22),          # port ikke tilladt
        ("", 80),
    ],
)
def test_rejected_targets(policy: Policy, host: str, port: int) -> None:
    with pytest.raises(TargetNotAllowed):
        check_target(policy, host, port)


@pytest.mark.parametrize("ports", [[0], [65536], [-1], [], ["abc"]])
def test_invalid_ports(ports: list) -> None:
    with pytest.raises(ValueError):
        Policy(allowed_ports=ports)


@pytest.mark.parametrize("net", ["0.0.0.0/0", "8.0.0.0/8", "::/0", "not-an-ip", "10.0.0.1/24"])
def test_invalid_networks(net: str) -> None:
    with pytest.raises(ValueError):
        Policy(allowed_networks=[net], allowed_ports=[80])


def test_unknown_key_rejected(tmp_path: Path) -> None:
    f = tmp_path / "p.yaml"
    f.write_text("allowed_ports: [80]\nscan_everything: true\n", encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(f)


@pytest.mark.parametrize("dom", ["443", "10.0.2.1", "host.123"])
def test_numeric_tld_rejected(dom: str):
    from winegresscheck.policy import Policy

    with pytest.raises(ValueError):
        Policy(allowed_domains=[dom], allowed_ports=[80])
