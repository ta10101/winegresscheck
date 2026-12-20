"""Samlet rapport over probes, DNS-tjek og firewall-snapshot.

Ren formatering: ingen netværk, ingen processer. Afgør også exit-code:
0 = ok, 1 = afvigelse, 2 = fejl.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .dns_check import DnsResult, DnsStatus
from .fw_snapshot import SnapshotDiff
from .i18n import t
from .probes import ProbeResult, ProbeStatus

EXIT_OK = 0
EXIT_DEVIATION = 1
EXIT_ERROR = 2


@dataclass(frozen=True)
class ProbeCheck:
    result: ProbeResult
    expected: ProbeStatus = ProbeStatus.ALLOWED

    @property
    def ok(self) -> bool:
        return self.result.status == self.expected


@dataclass
class Report:
    probes: list[ProbeCheck] = field(default_factory=list)
    dns: list[DnsResult] = field(default_factory=list)
    firewall: SnapshotDiff | None = None
    errors: list[str] = field(default_factory=list)

    @property
    def deviations(self) -> int:
        n = sum(not p.ok for p in self.probes)
        n += sum(d.status != DnsStatus.OK for d in self.dns)
        if self.firewall is not None and not self.firewall.ok:
            n += 1
        return n

    @property
    def exit_code(self) -> int:
        if self.errors:
            return EXIT_ERROR
        return EXIT_DEVIATION if self.deviations else EXIT_OK

    def to_dict(self) -> dict[str, Any]:
        return {
            "exit_code": self.exit_code,
            "deviations": self.deviations,
            "errors": list(self.errors),
            "probes": [
                {
                    "host": p.result.host,
                    "port": p.result.port,
                    "protocol": p.result.protocol,
                    "status": str(p.result.status),
                    "expected": str(p.expected),
                    "ok": p.ok,
                    "detail": p.result.detail,
                    "elapsed_ms": p.result.elapsed_ms,
                }
                for p in self.probes
            ],
            "dns": [
                {
                    "domain": d.domain,
                    "resolver": d.resolver,
                    "status": str(d.status),
                    "ok": d.status == DnsStatus.OK,
                    "system_ips": list(d.system_ips),
                    "resolver_ips": list(d.resolver_ips),
                    "detail": d.detail,
                    "elapsed_ms": d.elapsed_ms,
                }
                for d in self.dns
            ],
            "firewall": self.firewall.to_dict() if self.firewall is not None else None,
        }


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def _mark(ok: bool) -> str:
    return t("report.mark_ok") if ok else t("report.mark_dev")


def render_text(report: Report) -> str:
    lines: list[str] = []
    for p in report.probes:
        r = p.result
        lines.append(t(
            "report.probe", mark=_mark(p.ok), proto=r.protocol, host=r.host, port=r.port,
            status=r.status, expected=p.expected, detail=r.detail,
        ))
    for d in report.dns:
        via = f" via {d.resolver}" if d.resolver else ""
        lines.append(f"{_mark(d.status == DnsStatus.OK)}dns {d.domain}{via} {d.status} - {d.detail}")
    fw = report.firewall
    if fw is not None:
        if fw.ok:
            lines.append(t("report.fw_ok"))
        else:
            lines.append(t(
                "report.fw_dev", missing=len(fw.missing), unexpected=len(fw.unexpected),
                changed=len(fw.changed),
            ))
            lines += [t("report.missing", name=n) for n in fw.missing]
            lines += [t("report.unexpected", name=n) for n in fw.unexpected]
            lines += [
                f"    ~ {c.rule}.{c.field}: {c.expected!r} -> {c.actual!r}" for c in fw.changed
            ]
    lines += [t("report.error", e=e) for e in report.errors]
    status = t(f"report.status.{report.exit_code}")
    lines.append(
        t("report.result", status=status, dev=report.deviations, err=len(report.errors))
    )
    return "\n".join(lines)
