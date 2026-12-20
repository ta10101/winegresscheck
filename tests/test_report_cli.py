"""Offline tests for report + cli: alle netværks-/PowerShell-kald mockes."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from winegresscheck import cli
from winegresscheck.dns_check import DnsResult, DnsStatus
from winegresscheck.fw_snapshot import FieldChange, SnapshotDiff, SnapshotError
from winegresscheck.probes import ProbeResult, ProbeStatus
from winegresscheck.report import ProbeCheck, Report, render_json, render_text

POLICY = """\
allowed_networks: [127.0.0.1/32, 192.168.1.0/24]
allowed_domains: [example.com, "*.lan.test"]
allowed_ports: [80, 443]
timeout_seconds: 1.0
"""


def _probe(status: ProbeStatus = ProbeStatus.ALLOWED, host: str = "127.0.0.1") -> ProbeResult:
    return ProbeResult(host, 80, "tcp", status, "mock", 1.0)


def _dns(status: DnsStatus = DnsStatus.OK) -> DnsResult:
    return DnsResult("example.com", None, status, ("192.0.2.1",), (), "mock", 1.0)


@pytest.fixture
def cfg(tmp_path: Path) -> Path:
    p = tmp_path / "policy.yaml"
    p.write_text(POLICY, encoding="utf-8")
    return p


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> dict[str, list]:
    """Mock probe/check_dns/check_against_baseline; returnér kald-log."""
    log: dict[str, list] = {"probe": [], "dns": [], "fw": []}

    def fake_probe(policy, host, port, protocol, timeout=None):
        log["probe"].append((host, port, protocol))
        return ProbeResult(host, port, protocol, ProbeStatus.ALLOWED, "mock", 1.0)

    def fake_dns(policy, domain, *, resolver=None, timeout=None, **_):
        log["dns"].append((domain, resolver))
        return DnsResult(domain, resolver, DnsStatus.OK, ("192.0.2.1",), (), "mock", 1.0)

    def fake_fw(path):
        log["fw"].append(path)
        return SnapshotDiff()

    monkeypatch.setattr(cli, "probe", fake_probe)
    monkeypatch.setattr(cli, "check_dns", fake_dns)
    monkeypatch.setattr(cli, "check_against_baseline", fake_fw)
    return log


def _run(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    code = cli.main(list(argv), out=out)
    return code, out.getvalue()


# --- report ---------------------------------------------------------------


def test_report_ok_exit_0():
    r = Report(probes=[ProbeCheck(_probe())], dns=[_dns()], firewall=SnapshotDiff())
    assert r.exit_code == 0 and r.deviations == 0
    assert "Resultat: OK" in render_text(r)


def test_report_deviations_exit_1():
    diff = SnapshotDiff(missing=("A",), changed=(FieldChange("B", "action", "Block", "Allow"),))
    r = Report(
        probes=[ProbeCheck(_probe(ProbeStatus.TIMEOUT))],
        dns=[_dns(DnsStatus.FALLBACK)],
        firewall=diff,
    )
    assert r.exit_code == 1 and r.deviations == 3
    text = render_text(r)
    assert "AFV probe" in text and "mangler: A" in text and "B.action" in text


def test_expected_blocked_is_ok():
    assert ProbeCheck(_probe(ProbeStatus.BLOCKED), ProbeStatus.BLOCKED).ok


def test_errors_win_exit_2():
    r = Report(probes=[ProbeCheck(_probe(ProbeStatus.BLOCKED))], errors=["boom"])
    assert r.exit_code == 2
    assert "FEJL boom" in render_text(r)


def test_render_json_roundtrip():
    r = Report(probes=[ProbeCheck(_probe())], dns=[_dns()])
    data = json.loads(render_json(r))
    assert data["exit_code"] == 0
    assert data["probes"][0]["status"] == "allowed"
    assert data["dns"][0]["system_ips"] == ["192.0.2.1"]
    assert data["firewall"] is None


# --- parsing --------------------------------------------------------------


def test_parse_probe_variants():
    s = cli.parse_probe("[::1]:53/udp=blocked")
    assert (s.host, s.port, s.protocol, s.expected) == ("::1", 53, "udp", ProbeStatus.BLOCKED)
    assert cli.parse_probe("example.com:443").protocol == "tcp"


@pytest.mark.parametrize("bad", ["nohost", "h:x", "h:80/icmp", "h:80=maybe"])
def test_parse_probe_rejects(bad: str):
    with pytest.raises(Exception):
        cli.parse_probe(bad)


# --- cli ------------------------------------------------------------------


def test_cli_default_plan(cfg: Path, calls):
    code, out = _run("--config", str(cfg))
    assert code == 0
    # kun enkelt-vært + ikke-wildcard-domæne, alle porte
    assert sorted(calls["probe"]) == [
        ("127.0.0.1", 80, "tcp"), ("127.0.0.1", 443, "tcp"),
        ("example.com", 80, "tcp"), ("example.com", 443, "tcp"),
    ]
    assert calls["dns"] == [("example.com", None)]
    assert calls["fw"] == []
    assert "Resultat: OK" in out


def test_cli_json_and_explicit_checks(cfg: Path, calls, tmp_path: Path):
    base = tmp_path / "base.json"
    code, out = _run(
        "--config", str(cfg), "--json",
        "--probe", "127.0.0.1:80/udp", "--dns", "example.com@127.0.0.1", "--baseline", str(base),
    )
    assert code == 0
    data = json.loads(out)
    assert data["probes"][0]["protocol"] == "udp"
    assert calls["dns"] == [("example.com", "127.0.0.1")]
    assert calls["fw"] == [base]
    assert data["firewall"]["ok"] is True


def test_cli_deviation_exit_1(cfg: Path, calls, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        cli, "probe", lambda *a, **k: _probe(ProbeStatus.BLOCKED)
    )
    code, _ = _run("--config", str(cfg), "--probe", "127.0.0.1:80")
    assert code == 1


def test_cli_firewall_deviation_exit_1(cfg: Path, calls, monkeypatch, tmp_path: Path):
    monkeypatch.setattr(cli, "check_against_baseline", lambda p: SnapshotDiff(unexpected=("X",)))
    code, out = _run("--config", str(cfg), "--baseline", str(tmp_path / "b.json"))
    assert code == 1 and "uventet: X" in out


def test_cli_guard_rejection_exit_2(cfg: Path, monkeypatch: pytest.MonkeyPatch):
    # rigtig probe-funktion: guarden afviser før nogen socket oprettes
    def no_socket(*a, **k):
        raise AssertionError("socket må ikke oprettes")

    monkeypatch.setattr("socket.create_connection", no_socket)
    code, out = _run("--config", str(cfg), "--probe", "8.8.8.8:80")
    assert code == 2 and "ikke i allowlisten" in out


def test_cli_snapshot_error_exit_2(cfg: Path, calls, monkeypatch, tmp_path: Path):
    def boom(path):
        raise SnapshotError("PowerShell kunne ikke køres")

    monkeypatch.setattr(cli, "check_against_baseline", boom)
    code, out = _run("--config", str(cfg), "--json", "--baseline", str(tmp_path / "b.json"))
    assert code == 2
    assert json.loads(out)["errors"] == ["firewall: PowerShell kunne ikke køres"]


def test_cli_bad_policy_exit_2(tmp_path: Path, calls):
    bad = tmp_path / "bad.yaml"
    bad.write_text("allowed_ports: []\n", encoding="utf-8")
    code, out = _run("--config", str(bad))
    assert code == 2 and "policy:" in out
    assert calls["probe"] == [] and calls["dns"] == []


def test_cli_missing_config_exit_2(tmp_path: Path, calls):
    code, _ = _run("--config", str(tmp_path / "nope.yaml"))
    assert code == 2


def test_cli_bad_args_exit_2(capsys):
    assert cli.main(["--probe", "x"]) == 2


# --- --init ---------------------------------------------------------------


def _answers(monkeypatch: pytest.MonkeyPatch, *answers: str) -> list[str]:
    it = iter(answers)
    prompts: list[str] = []

    def fake_input(prompt: str = "") -> str:
        prompts.append(prompt)
        return next(it)

    monkeypatch.setattr("builtins.input", fake_input)
    return prompts


def test_init_writes_valid_policy_with_defaults(tmp_path: Path, monkeypatch, calls):
    target = tmp_path / "new.yaml"
    _answers(monkeypatch, "10.0.2.1, 192.168.1.0/24", "example.com", "", "", str(target), "n")
    code, out = _run("--init")
    assert code == 0 and "Gemt:" in out
    pol = cli.load_policy(target)
    assert [str(n) for n in pol.allowed_networks] == ["10.0.2.1/32", "192.168.1.0/24"]
    assert pol.allowed_ports == [53, 80, 443] and pol.timeout_seconds == 2.0
    assert calls["probe"] == []  # testen blev ikke kørt


def test_init_reprompts_on_invalid_then_runs(tmp_path: Path, monkeypatch, calls):
    target = tmp_path / "p.yaml"
    _answers(
        monkeypatch,
        "0.0.0.0/0", "", "80", "1", str(target),  # for bredt net -> afvist
        "127.0.0.1", "", "80", "1", str(target), "j",
    )
    code, out = _run("--init")
    assert "Ugyldig policy" in out and code == 0
    assert calls["probe"] == [("127.0.0.1", 80, "tcp")]


def test_init_gives_up_and_saves_nothing(tmp_path: Path, monkeypatch):
    target = tmp_path / "x.yaml"
    _answers(monkeypatch, *(["127.0.0.1", "", "abc", "", str(target)] * 3))
    code, out = _run("--init")
    assert code == 2 and not target.exists()
    assert "intet gemt" in out
