"""CLI: `python -m winegresscheck --config policy.yaml [--json]` eller `--init`.

Exit-codes: 0 = ok, 1 = afvigelse, 2 = fejl (policy, guard, snapshot, argumenter).

Uden `--probe/--dns/--baseline` bygges en standardplan fra policyen:
TCP-probe af enkelt-værter (/32, /128) og ikke-wildcard-domæner på alle
tilladte porte (forventet `allowed`) + DNS-tjek af ikke-wildcard-domæner.
Alle mål går gennem allowlist-guarden i `probes`/`dns_check`.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO, cast

from .dns_check import check_dns
from .fw_snapshot import SnapshotError, check_against_baseline
from .i18n import YES_WORDS, t
import yaml

from .policy import Policy, PolicyError, TargetNotAllowed, load_policy
from .probes import Protocol, ProbeStatus, probe
from .report import EXIT_ERROR, ProbeCheck, Report, render_json, render_text


@dataclass(frozen=True)
class ProbeSpec:
    host: str
    port: int
    protocol: Protocol = "tcp"
    expected: ProbeStatus = ProbeStatus.ALLOWED


def parse_probe(spec: str) -> ProbeSpec:
    """`host:port[/tcp|udp][=allowed|blocked|timeout]`; IPv6 som `[::1]:80`."""
    body, _, expect = spec.partition("=")
    body, _, proto = body.partition("/")
    host, sep, port = body.rpartition(":")
    if not sep or not host or not port.isdigit():
        raise argparse.ArgumentTypeError(t("cli.bad_probe", spec=spec))
    proto = (proto or "tcp").lower()
    if proto not in ("tcp", "udp"):
        raise argparse.ArgumentTypeError(t("cli.bad_proto", proto=proto))
    try:
        expected = ProbeStatus((expect or "allowed").lower())
    except ValueError as exc:
        raise argparse.ArgumentTypeError(t("cli.bad_expect", expect=expect)) from exc
    return ProbeSpec(host.strip("[]"), int(port), cast(Protocol, proto), expected)


def parse_dns(spec: str) -> tuple[str, str | None]:
    """`domæne[@resolver-ip]`."""
    domain, _, resolver = spec.partition("@")
    if not domain:
        raise argparse.ArgumentTypeError(t("cli.bad_dns", spec=spec))
    return domain, resolver or None


def default_plan(policy: Policy) -> tuple[list[ProbeSpec], list[tuple[str, str | None]]]:
    hosts = [str(n.network_address) for n in policy.allowed_networks if n.num_addresses == 1]
    domains = [d for d in policy.allowed_domains if "*" not in d]
    probes = [ProbeSpec(h, p) for h in hosts + domains for p in policy.allowed_ports]
    return probes, [(d, None) for d in domains]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="winegresscheck", description=t("cli.description"))
    p.add_argument("--config", type=Path, help=t("cli.help.config"))
    p.add_argument("--init", action="store_true", help=t("cli.help.init"))
    p.add_argument("--json", action="store_true", help=t("cli.help.json"))
    p.add_argument("--probe", action="append", type=parse_probe, default=[], metavar="SPEC",
                   help=t("cli.help.probe"))
    p.add_argument("--dns", action="append", type=parse_dns, default=[], metavar="SPEC",
                   help=t("cli.help.dns"))
    p.add_argument("--baseline", type=Path, help=t("cli.help.baseline"))
    p.add_argument("--timeout", type=float, help=t("cli.help.timeout"))
    return p


def run(args: argparse.Namespace) -> Report:
    report = Report()
    try:
        policy = load_policy(args.config)
    except PolicyError as exc:
        report.errors.append(f"policy: {exc}")
        return report

    probe_specs, dns_specs = args.probe, args.dns
    if not (probe_specs or dns_specs or args.baseline):
        probe_specs, dns_specs = default_plan(policy)

    for s in probe_specs:
        try:
            res = probe(policy, s.host, s.port, s.protocol, args.timeout)
            report.probes.append(ProbeCheck(res, s.expected))
        except (TargetNotAllowed, ValueError) as exc:
            report.errors.append(f"probe {s.host}:{s.port}: {exc}")
    for domain, resolver in dns_specs:
        try:
            report.dns.append(check_dns(policy, domain, resolver=resolver, timeout=args.timeout))
        except (TargetNotAllowed, ValueError) as exc:
            report.errors.append(f"dns {domain}: {exc}")
    if args.baseline:
        try:
            report.firewall = check_against_baseline(args.baseline)
        except SnapshotError as exc:
            report.errors.append(f"firewall: {exc}")
    return report


def _split(raw: str) -> list[str]:
    return [x.strip() for x in raw.split(",") if x.strip()]


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    return input(f"{prompt}{suffix}: ").strip() or default


def _yes(prompt: str) -> bool:
    return _ask(f"{prompt} {t('init.yes_no')}", "n").lower() in YES_WORDS


def _prompt_policy(default_file: str) -> tuple[Policy, Path]:
    nets = _split(_ask(t("init.ips")))
    doms = _split(_ask(t("init.domains")))
    ports_raw = _split(_ask(t("init.ports"), "53,80,443"))
    timeout_raw = _ask(t("init.timeout"), "2.0")
    path = Path(_ask(t("init.file"), default_file))
    try:
        ports = [int(x) for x in ports_raw]
        timeout = float(timeout_raw)
    except ValueError as exc:
        raise PolicyError(t("init.bad_number", exc=exc)) from exc
    # bare IP'er -> /32 resp. /128 via ip_network i skemaet
    try:
        policy = Policy.model_validate({
            "allowed_networks": nets, "allowed_domains": doms,
            "allowed_ports": ports, "timeout_seconds": timeout,
        })
    except ValueError as exc:
        raise PolicyError(str(exc)) from exc
    return policy, path


def init_flow(args: argparse.Namespace, out: TextIO, attempts: int = 3) -> int:
    """Spørg interaktivt, valider mod Policy-skemaet, gem YAML og kør evt. test."""
    default_file = str(args.config or "policy.yaml")
    try:
        for _ in range(attempts):
            try:
                policy, path = _prompt_policy(default_file)
                break
            except PolicyError as exc:
                print(t("init.invalid", exc=exc), file=out)
        else:
            print(t("init.too_many"), file=out)
            return EXIT_ERROR
        if path.exists() and not _yes(t("init.overwrite", path=path)):
            print(t("init.aborted_nothing"), file=out)
            return EXIT_ERROR
        data = {
            "allowed_networks": [str(n) for n in policy.allowed_networks],
            "allowed_domains": list(policy.allowed_domains),
            "allowed_ports": list(policy.allowed_ports),
            "timeout_seconds": policy.timeout_seconds,
        }
        path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        print(t("init.saved", path=path), file=out)
        if not _yes(t("init.run_now")):
            return 0
    except (EOFError, KeyboardInterrupt):
        print("\n" + t("init.aborted"), file=out)
        return EXIT_ERROR
    except OSError as exc:
        print(t("init.cannot_save", exc=exc), file=out)
        return EXIT_ERROR
    args.config = path
    return _report(args, out)


def _report(args: argparse.Namespace, out: TextIO) -> int:
    report = run(args)
    print(render_json(report) if args.json else render_text(report), file=out)
    return report.exit_code


def main(argv: Sequence[str] | None = None, out: TextIO | None = None) -> int:
    out = out or sys.stdout
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        if not args.init and args.config is None:
            parser.error(t("cli.need_config"))
    except SystemExit as exc:  # argparse: --help -> 0, fejl -> 2
        return EXIT_ERROR if exc.code else 0
    if args.init:
        return init_flow(args, out)
    return _report(args, out)


if __name__ == "__main__":
    sys.exit(main())
