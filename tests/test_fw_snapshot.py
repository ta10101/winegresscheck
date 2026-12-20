"""Offline tests: PowerShell mockes; rigtige subprocess-kald blokeres."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from winegresscheck import fw_snapshot
from winegresscheck.fw_snapshot import (
    EXPORT_SCRIPT,
    FwRule,
    PowerShellReader,
    SnapshotError,
    assert_read_only,
    check_against_baseline,
    compare,
    dump_baseline,
    export_rules,
    load_baseline,
    parse_rules,
    save_baseline,
)

PS_RULES = [
    {
        "Name": "B-Rule",
        "DisplayName": "Block telnet",
        "Enabled": "True",
        "Action": "Block",
        "Profile": "Any",
        "Protocol": "TCP",
        "RemotePort": ["23"],
        "RemoteAddress": ["Any"],
        "Program": "Any",
    },
    {
        "Name": "A-Rule",
        "DisplayName": "Allow https",
        "Enabled": "False",
        "Action": "Allow",
        "Profile": "Domain, Private",
        "Protocol": "TCP",
        "RemotePort": ["443", "8443"],
        "RemoteAddress": ["10.0.0.0/8"],
        "Program": "C:\\app.exe",
    },
]


@pytest.fixture(autouse=True)
def _no_real_processes(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: Any, **_k: Any) -> None:
        raise AssertionError("rigtigt subprocess-kald i test")

    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)


class FakeRunner:
    def __init__(self, stdout: str = "", returncode: int = 0, stderr: str = "") -> None:
        self.stdout, self.returncode, self.stderr = stdout, returncode, stderr
        self.calls: list[list[str]] = []

    def __call__(self, cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(cmd)
        assert kwargs["capture_output"] and kwargs["text"] and kwargs["timeout"] > 0
        return subprocess.CompletedProcess(cmd, self.returncode, self.stdout, self.stderr)


def reader(stdout: str = "", **kw: Any) -> tuple[PowerShellReader, FakeRunner]:
    fake = FakeRunner(stdout, **kw)
    return PowerShellReader(runner=fake), fake


# --- read-only guard ------------------------------------------------------


def test_export_script_is_read_only() -> None:
    assert_read_only(EXPORT_SCRIPT)
    assert "Get-NetFirewallRule -Direction Outbound" in EXPORT_SCRIPT


@pytest.mark.parametrize(
    "script",
    [
        "Set-NetFirewallRule -Name x -Enabled False",
        "new-netfirewallrule -DisplayName x",
        "Remove-NetFirewallRule -Name x",
        "Disable-NetFirewallRule -Name x",
        "netsh advfirewall set allprofiles state off",
        "iex 'Get-Date'",
    ],
)
def test_write_scripts_rejected_before_run(script: str) -> None:
    ps, fake = reader("[]")
    with pytest.raises(SnapshotError, match="read-only"):
        ps.run(script)
    assert fake.calls == []


# --- PowerShell-helper ----------------------------------------------------


def test_reader_command_line() -> None:
    ps, fake = reader("[]")
    assert ps.run() == "[]"
    cmd = fake.calls[0]
    assert cmd[:4] == ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command"]
    assert cmd[4] == EXPORT_SCRIPT


def test_reader_nonzero_exit() -> None:
    ps, _ = reader("", returncode=1, stderr="Access denied\nmore")
    with pytest.raises(SnapshotError, match="exit 1: Access denied"):
        ps.run()


@pytest.mark.parametrize(
    "exc", [FileNotFoundError("powershell.exe"), subprocess.TimeoutExpired("ps", 1)]
)
def test_reader_launch_errors(exc: Exception) -> None:
    def runner(*_a: Any, **_k: Any) -> Any:
        raise exc

    with pytest.raises(SnapshotError, match="kunne ikke"):
        PowerShellReader(runner=runner).run()


# --- parsning -------------------------------------------------------------


def test_parse_list_sorted_and_normalized() -> None:
    rules = parse_rules(json.dumps(PS_RULES))
    assert [r.name for r in rules] == ["A-Rule", "B-Rule"]
    a = rules[0]
    assert a.enabled is False
    assert a.remote_ports == ("443", "8443")
    assert a.program == "C:\\app.exe"
    assert rules[1].enabled is True


def test_parse_single_object_and_scalars() -> None:
    raw = {"Name": "X", "Enabled": True, "RemotePort": "53", "RemoteAddress": None}
    (r,) = parse_rules(json.dumps(raw))
    assert r.remote_ports == ("53",) and r.remote_addresses == ("Any",)


@pytest.mark.parametrize("text", ["", "   \n"])
def test_parse_empty_output(text: str) -> None:
    assert parse_rules(text) == []


@pytest.mark.parametrize(
    ("text", "msg"),
    [
        ("{not json", "ugyldig JSON"),
        ("42", "JSON-liste"),
        ('[{"DisplayName": "x"}]', "uden Name"),
        ('[{"Name": "x"}, {"Name": "x"}]', "dublerede"),
    ],
)
def test_parse_errors(text: str, msg: str) -> None:
    with pytest.raises(SnapshotError, match=msg):
        parse_rules(text)


def test_export_rules_uses_reader() -> None:
    ps, fake = reader(json.dumps(PS_RULES))
    assert len(export_rules(ps)) == 2
    assert len(fake.calls) == 1


# --- baseline round-trip --------------------------------------------------


def test_baseline_roundtrip(tmp_path: Path) -> None:
    rules = parse_rules(json.dumps(PS_RULES))
    path = tmp_path / "baseline.json"
    save_baseline(rules, path)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["version"] == 1 and data["rules"][0]["name"] == "A-Rule"
    assert load_baseline(path) == rules
    assert json.loads(dump_baseline(rules)) == data


def test_load_baseline_missing(tmp_path: Path) -> None:
    with pytest.raises(SnapshotError, match="kan ikke læse"):
        load_baseline(tmp_path / "nope.json")


# --- sammenligning --------------------------------------------------------


def test_compare_identical_ok() -> None:
    rules = parse_rules(json.dumps(PS_RULES))
    diff = compare(rules, list(reversed(rules)))
    assert diff.ok and diff.to_dict()["ok"] is True


def test_compare_detects_drift() -> None:
    base = [
        FwRule("keep", action="Block", remote_ports=("23",)),
        FwRule("gone"),
    ]
    cur = [
        FwRule("keep", action="Allow", remote_ports=("23", "24")),
        FwRule("rogue"),
    ]
    diff = compare(base, cur)
    assert not diff.ok
    assert diff.missing == ("gone",)
    assert diff.unexpected == ("rogue",)
    assert {(c.field, c.expected, c.actual) for c in diff.changed} == {
        ("action", "Block", "Allow"),
        ("remote_ports", ("23",), ("23", "24")),
    }
    json.dumps(diff.to_dict())  # serialiserbar


def test_compare_field_subset_and_unknown() -> None:
    base, cur = [FwRule("r", enabled=True, action="Block")], [FwRule("r", enabled=False)]
    assert [c.field for c in compare(base, cur, fields=["enabled"]).changed] == ["enabled"]
    with pytest.raises(ValueError, match="ukendte"):
        compare(base, cur, fields=["bogus"])


def test_check_against_baseline(tmp_path: Path) -> None:
    path = tmp_path / "b.json"
    save_baseline(parse_rules(json.dumps(PS_RULES)), path)
    drifted = [dict(PS_RULES[0], Action="Allow"), PS_RULES[1]]
    ps, _ = reader(json.dumps(drifted))
    diff = check_against_baseline(path, ps)
    assert [(c.rule, c.field) for c in diff.changed] == [("B-Rule", "action")]


def test_module_has_no_write_cmdlets() -> None:
    src = Path(fw_snapshot.__file__).read_text(encoding="utf-8")
    code = src.split("_WRITE_CMDLETS")[0]  # alt før denylisten
    assert_read_only(code)
