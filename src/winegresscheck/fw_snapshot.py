"""Read-only eksport og sammenligning af udgående Windows Firewall-regler.

Al PowerShell-kørsel sker i `PowerShellReader` (isoleret helper): et fast,
read-only script (`Get-NetFirewallRule` + filtre -> JSON). Scriptet valideres
mod en denylist af skrivende cmdlets før kørsel. Modulet ændrer aldrig regler.

Kun stdlib; ingen nye dependencies.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .i18n import t

# --- isoleret PowerShell-helper -------------------------------------------

EXPORT_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
Get-NetFirewallRule -Direction Outbound | ForEach-Object {
  $p = $_ | Get-NetFirewallPortFilter
  $a = $_ | Get-NetFirewallAddressFilter
  $f = $_ | Get-NetFirewallApplicationFilter
  [pscustomobject]@{
    Name            = [string]$_.Name
    DisplayName     = [string]$_.DisplayName
    Enabled         = [string]$_.Enabled
    Action          = [string]$_.Action
    Profile         = [string]$_.Profile
    Protocol        = [string]$p.Protocol
    RemotePort      = @($p.RemotePort | ForEach-Object { [string]$_ })
    RemoteAddress   = @($a.RemoteAddress | ForEach-Object { [string]$_ })
    Program         = [string]$f.Program
  }
} | ConvertTo-Json -Depth 3 -Compress
"""

_WRITE_CMDLETS = re.compile(
    r"\b(Set|New|Remove|Enable|Disable|Rename|Copy|Import|Restore)-Net\w*"
    r"|\bnetsh\b|\bInvoke-Expression\b|\biex\b",
    re.IGNORECASE,
)

Runner = Callable[..., subprocess.CompletedProcess[str]]


class SnapshotError(RuntimeError):
    """Eksport/parsning af firewall-snapshot fejlede."""


def assert_read_only(script: str) -> None:
    """Afvis scripts med skrivende firewall-cmdlets."""
    match = _WRITE_CMDLETS.search(script)
    if match:
        raise SnapshotError(t("fw.not_readonly", cmd=match.group(0)))


@dataclass(frozen=True)
class PowerShellReader:
    """Eneste sted der starter en proces. `runner` kan mockes i tests."""

    runner: Runner = subprocess.run
    timeout: float = 60.0
    executable: str = "powershell.exe"

    def run(self, script: str = EXPORT_SCRIPT) -> str:
        assert_read_only(script)
        cmd = [self.executable, "-NoProfile", "-NonInteractive", "-Command", script]
        try:
            proc = self.runner(
                cmd, capture_output=True, text=True, timeout=self.timeout, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SnapshotError(t("fw.ps_failed", exc=exc)) from exc
        if proc.returncode != 0:
            err = (proc.stderr or "").strip().splitlines()
            raise SnapshotError(f"PowerShell exit {proc.returncode}: {err[0] if err else ''}")
        return proc.stdout


# --- model ----------------------------------------------------------------

COMPARED_FIELDS = (
    "enabled",
    "action",
    "profile",
    "protocol",
    "remote_ports",
    "remote_addresses",
    "program",
)


@dataclass(frozen=True)
class FwRule:
    name: str
    display_name: str = ""
    enabled: bool = True
    action: str = "Allow"
    profile: str = "Any"
    protocol: str = "Any"
    remote_ports: tuple[str, ...] = ("Any",)
    remote_addresses: tuple[str, ...] = ("Any",)
    program: str = "Any"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["remote_ports"] = list(self.remote_ports)
        d["remote_addresses"] = list(self.remote_addresses)
        return d


def _as_tuple(value: Any) -> tuple[str, ...]:
    if value is None or value == "":
        return ("Any",)
    items = value if isinstance(value, list) else [value]
    return tuple(sorted(str(v) for v in items)) or ("Any",)


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"true", "1", "yes"}


def _rule_from(raw: dict[str, Any]) -> FwRule:
    """Accepterer både PowerShell-nøgler (PascalCase) og baseline-nøgler (snake_case)."""

    def get(*keys: str, default: Any = None) -> Any:
        for k in keys:
            if k in raw and raw[k] is not None:
                return raw[k]
        return default

    name = get("Name", "name")
    if not name:
        raise SnapshotError(t("fw.no_name"))
    return FwRule(
        name=str(name),
        display_name=str(get("DisplayName", "display_name", default="")),
        enabled=_as_bool(get("Enabled", "enabled", default=True)),
        action=str(get("Action", "action", default="Allow")),
        profile=str(get("Profile", "profile", default="Any")),
        protocol=str(get("Protocol", "protocol", default="Any")),
        remote_ports=_as_tuple(get("RemotePort", "remote_ports")),
        remote_addresses=_as_tuple(get("RemoteAddress", "remote_addresses")),
        program=str(get("Program", "program", default="Any") or "Any"),
    )


def parse_rules(text: str) -> list[FwRule]:
    """Parse JSON fra ConvertTo-Json (objekt, liste eller tom) til sorterede regler."""
    if not text.strip():
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SnapshotError(t("fw.bad_json", msg=exc.msg)) from exc
    if isinstance(data, dict):
        data = data.get("rules", [data]) if "rules" in data else [data]
    if not isinstance(data, list):
        raise SnapshotError(t("fw.not_list"))
    rules = [_rule_from(r) for r in data if isinstance(r, dict)]
    names = [r.name for r in rules]
    dupes = {n for n in names if names.count(n) > 1}
    if dupes:
        raise SnapshotError(t("fw.dupes", names=sorted(dupes)))
    return sorted(rules, key=lambda r: r.name)


# --- eksport / baseline ---------------------------------------------------


def export_rules(reader: PowerShellReader | None = None) -> list[FwRule]:
    """Hent aktuelle udgående regler (read-only)."""
    return parse_rules((reader or PowerShellReader()).run())


def dump_baseline(rules: Iterable[FwRule]) -> str:
    payload = {"version": 1, "rules": [r.to_dict() for r in sorted(rules, key=lambda r: r.name)]}
    return json.dumps(payload, indent=2, ensure_ascii=False)


def save_baseline(rules: Iterable[FwRule], path: Path) -> None:
    path.write_text(dump_baseline(rules) + "\n", encoding="utf-8")


def load_baseline(path: Path) -> list[FwRule]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SnapshotError(t("fw.read_baseline", exc=exc)) from exc
    return parse_rules(text)


# --- sammenligning --------------------------------------------------------


@dataclass(frozen=True)
class FieldChange:
    rule: str
    field: str
    expected: Any
    actual: Any


@dataclass(frozen=True)
class SnapshotDiff:
    missing: tuple[str, ...] = ()
    unexpected: tuple[str, ...] = ()
    changed: tuple[FieldChange, ...] = field(default_factory=tuple)

    @property
    def ok(self) -> bool:
        return not (self.missing or self.unexpected or self.changed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "missing": list(self.missing),
            "unexpected": list(self.unexpected),
            "changed": [asdict(c) for c in self.changed],
        }


def compare(
    baseline: Sequence[FwRule],
    current: Sequence[FwRule],
    fields: Sequence[str] = COMPARED_FIELDS,
) -> SnapshotDiff:
    """Sammenlign på regelnavn. Ingen sideeffekter."""
    unknown = set(fields) - set(COMPARED_FIELDS)
    if unknown:
        raise ValueError(t("fw.unknown_fields", fields=sorted(unknown)))
    base = {r.name: r for r in baseline}
    cur = {r.name: r for r in current}
    changes = [
        FieldChange(name, f, getattr(base[name], f), getattr(cur[name], f))
        for name in sorted(base.keys() & cur.keys())
        for f in fields
        if getattr(base[name], f) != getattr(cur[name], f)
    ]
    return SnapshotDiff(
        missing=tuple(sorted(base.keys() - cur.keys())),
        unexpected=tuple(sorted(cur.keys() - base.keys())),
        changed=tuple(changes),
    )


def check_against_baseline(path: Path, reader: PowerShellReader | None = None) -> SnapshotDiff:
    return compare(load_baseline(path), export_rules(reader))
