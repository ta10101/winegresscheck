"""Minimal i18n: texts follow the OS language (Danish -> "da", otherwise "en").

Override with the environment variable WINEGRESSCHECK_LANG=da|en.
Stdlib only; no network or process calls.
"""

from __future__ import annotations

import locale
import os
import sys
from functools import lru_cache
from typing import Any

SUPPORTED = ("da", "en")
DEFAULT = "en"
ENV_VAR = "WINEGRESSCHECK_LANG"
_LANG_DANISH = 0x06  # Windows primary language id

MESSAGES: dict[str, dict[str, str]] = {
    "en": {
        # policy / guard
        "policy.networks_list": "allowed_networks must be a list",
        "policy.bad_cidr": "invalid IP/CIDR: {raw!r}",
        "policy.too_broad": "network too broad: {net}",
        "policy.public_too_broad": "public network {net} is broader than /{prefix}",
        "policy.bad_domain": "invalid domain: {raw!r}",
        "policy.bad_port": "invalid port: {port!r}",
        "policy.read": "cannot read policy: {exc}",
        "policy.not_object": "policy must be a YAML mapping",
        "guard.port": "port {port!r} is not allowed",
        "guard.empty": "empty target",
        "guard.ip": "IP {ip} is not in the allowlist",
        "guard.domain": "domain {name!r} is not in the allowlist",
        # probes
        "probe.timeout": "timeout must be > 0",
        "probe.protocol": "unknown protocol: {protocol!r}",
        "probe.no_reply": "no reply",
        "probe.refused": "refused",
        "probe.local_denied": "denied locally (firewall)",
        "probe.connected": "connected",
        "probe.unreachable": "port unreachable",
        "probe.reply": "reply received",
        # dns
        "dns.truncated_name": "truncated name",
        "dns.name_too_long": "name too long",
        "dns.short_reply": "reply too short",
        "dns.bad_txid": "wrong transaction id",
        "dns.not_reply": "not a reply",
        "dns.truncated_record": "truncated record",
        "dns.truncated_rdata": "truncated rdata",
        "dns.wildcard": "wildcard cannot be looked up",
        "dns.needs_domain": "DNS check requires a domain, not an IP",
        "dns.resolver_ip": "resolver must be an IP",
        "dns.sys_no_answer": "system resolver did not answer",
        "dns.no_answer_fallback": "{res_ip} did not answer; another resolver was used",
        "dns.no_answer": "{res_ip} did not answer",
        "dns.failed_fallback": "{res_ip} failed ({exc}); another resolver was used",
        "dns.unexpected": "unexpected IPs: {extra}",
        "dns.mismatch": "system and resolver share no IPs",
        "dns.no_addresses": "no addresses",
        "dns.ok": "{n} address(es)",
        # firewall snapshot
        "fw.not_readonly": "not read-only: {cmd!r}",
        "fw.ps_failed": "PowerShell could not be run: {exc}",
        "fw.no_name": "rule without Name",
        "fw.bad_json": "invalid JSON: {msg}",
        "fw.not_list": "expected a JSON list of rules",
        "fw.dupes": "duplicate rule names: {names}",
        "fw.read_baseline": "cannot read baseline: {exc}",
        "fw.unknown_fields": "unknown fields: {fields}",
        # report
        "report.mark_ok": "OK  ",
        "report.mark_dev": "DEV ",
        "report.probe": "{mark}probe {proto}/{host}:{port} {status} (expected {expected}) - {detail}",
        "report.fw_ok": "OK  firewall matches baseline",
        "report.fw_dev": "DEV firewall: {missing} missing, {unexpected} unexpected,"
        " {changed} changed fields",
        "report.missing": "    - missing: {name}",
        "report.unexpected": "    + unexpected: {name}",
        "report.error": "ERROR {e}",
        "report.status.0": "OK",
        "report.status.1": "DEVIATION",
        "report.status.2": "ERROR",
        "report.result": "Result: {status} ({dev} deviation(s), {err} error(s))",
        # cli
        "cli.description": "Local, defensive Windows firewall and egress tester.",
        "cli.help.config": "policy file (YAML)",
        "cli.help.init": "interactive setup of a policy file",
        "cli.help.json": "JSON output instead of text",
        "cli.help.probe": "host:port[/tcp|udp][=allowed|blocked|timeout] (repeatable)",
        "cli.help.dns": "domain[@resolver-ip] (repeatable)",
        "cli.help.baseline": "firewall baseline (JSON) to compare against",
        "cli.help.timeout": "timeout in seconds (max. the policy's)",
        "cli.bad_probe": "invalid probe: {spec!r}",
        "cli.bad_proto": "unknown protocol: {proto!r}",
        "cli.bad_expect": "unknown expectation: {expect!r}",
        "cli.bad_dns": "invalid dns target: {spec!r}",
        "cli.need_config": "--config is required (or use --init)",
        # init
        "init.ips": "Allowed IPs/CIDR (comma-separated, e.g. 10.0.2.1)",
        "init.domains": "Allowed domains (comma-separated, optional)",
        "init.ports": "Ports to test",
        "init.timeout": "Timeout in seconds",
        "init.file": "File name to save",
        "init.yes_no": "(y/n)",
        "init.bad_number": "invalid number: {exc}",
        "init.invalid": "Invalid policy: {exc}\nPlease try again.",
        "init.too_many": "Too many invalid attempts; nothing saved.",
        "init.overwrite": "{path} exists. Overwrite?",
        "init.aborted_nothing": "Aborted; nothing saved.",
        "init.saved": "Saved: {path}",
        "init.run_now": "Run the test now?",
        "init.aborted": "Aborted.",
        "init.cannot_save": "Cannot save: {exc}",
    },
    "da": {
        "policy.networks_list": "allowed_networks skal være en liste",
        "policy.bad_cidr": "ugyldig IP/CIDR: {raw!r}",
        "policy.too_broad": "for bredt net: {net}",
        "policy.public_too_broad": "offentligt net {net} er bredere end /{prefix}",
        "policy.bad_domain": "ugyldigt domæne: {raw!r}",
        "policy.bad_port": "ugyldig port: {port!r}",
        "policy.read": "kan ikke læse policy: {exc}",
        "policy.not_object": "policy skal være et YAML-objekt",
        "guard.port": "port {port!r} er ikke tilladt",
        "guard.empty": "tomt mål",
        "guard.ip": "IP {ip} er ikke i allowlisten",
        "guard.domain": "domæne {name!r} er ikke i allowlisten",
        "probe.timeout": "timeout skal være > 0",
        "probe.protocol": "ukendt protokol: {protocol!r}",
        "probe.no_reply": "intet svar",
        "probe.refused": "afvist",
        "probe.local_denied": "nægtet lokalt (firewall)",
        "probe.connected": "forbundet",
        "probe.unreachable": "port ikke tilgængelig",
        "probe.reply": "svar modtaget",
        "dns.truncated_name": "afkortet navn",
        "dns.name_too_long": "navn for langt",
        "dns.short_reply": "for kort svar",
        "dns.bad_txid": "forkert transaktions-id",
        "dns.not_reply": "ikke et svar",
        "dns.truncated_record": "afkortet record",
        "dns.truncated_rdata": "afkortet rdata",
        "dns.wildcard": "wildcard kan ikke slås op",
        "dns.needs_domain": "DNS-tjek kræver et domæne, ikke en IP",
        "dns.resolver_ip": "resolver skal være en IP",
        "dns.sys_no_answer": "system-resolver svarede ikke",
        "dns.no_answer_fallback": "{res_ip} svarede ikke; anden resolver brugt",
        "dns.no_answer": "{res_ip} svarede ikke",
        "dns.failed_fallback": "{res_ip} fejlede ({exc}); anden resolver brugt",
        "dns.unexpected": "uventede IP'er: {extra}",
        "dns.mismatch": "system og resolver uden fælles IP'er",
        "dns.no_addresses": "ingen adresser",
        "dns.ok": "{n} adresse(r)",
        "fw.not_readonly": "ikke read-only: {cmd!r}",
        "fw.ps_failed": "PowerShell kunne ikke køres: {exc}",
        "fw.no_name": "regel uden Name",
        "fw.bad_json": "ugyldig JSON: {msg}",
        "fw.not_list": "forventede JSON-liste af regler",
        "fw.dupes": "dublerede regelnavne: {names}",
        "fw.read_baseline": "kan ikke læse baseline: {exc}",
        "fw.unknown_fields": "ukendte felter: {fields}",
        "report.mark_ok": "OK  ",
        "report.mark_dev": "AFV ",
        "report.probe": "{mark}probe {proto}/{host}:{port} {status} (forventet {expected}) - {detail}",
        "report.fw_ok": "OK  firewall matcher baseline",
        "report.fw_dev": "AFV firewall: {missing} mangler, {unexpected} uventede,"
        " {changed} ændrede felter",
        "report.missing": "    - mangler: {name}",
        "report.unexpected": "    + uventet: {name}",
        "report.error": "FEJL {e}",
        "report.status.0": "OK",
        "report.status.1": "AFVIGELSE",
        "report.status.2": "FEJL",
        "report.result": "Resultat: {status} ({dev} afvigelse(r), {err} fejl)",
        "cli.description": "Lokal, defensiv Windows firewall- og egress-tester.",
        "cli.help.config": "policy-fil (YAML)",
        "cli.help.init": "interaktiv opsætning af policy-fil",
        "cli.help.json": "JSON-uddata i stedet for tekst",
        "cli.help.probe": "host:port[/tcp|udp][=allowed|blocked|timeout] (gentag)",
        "cli.help.dns": "domæne[@resolver-ip] (gentag)",
        "cli.help.baseline": "firewall-baseline (JSON) at sammenligne med",
        "cli.help.timeout": "timeout i sekunder (maks. policyens)",
        "cli.bad_probe": "ugyldig probe: {spec!r}",
        "cli.bad_proto": "ukendt protokol: {proto!r}",
        "cli.bad_expect": "ukendt forventning: {expect!r}",
        "cli.bad_dns": "ugyldigt dns-mål: {spec!r}",
        "cli.need_config": "--config er påkrævet (eller brug --init)",
        "init.ips": "Tilladte IP'er/CIDR (komma-separeret, f.eks. 10.0.2.1)",
        "init.domains": "Tilladte domæner (komma-separeret, valgfrit)",
        "init.ports": "Porte der skal testes",
        "init.timeout": "Timeout i sekunder",
        "init.file": "Filnavn der skal gemmes",
        "init.yes_no": "(j/n)",
        "init.bad_number": "ugyldigt tal: {exc}",
        "init.invalid": "Ugyldig policy: {exc}\nPrøv igen.",
        "init.too_many": "For mange ugyldige forsøg; intet gemt.",
        "init.overwrite": "{path} findes. Overskriv?",
        "init.aborted_nothing": "Afbrudt; intet gemt.",
        "init.saved": "Gemt: {path}",
        "init.run_now": "Kør testen nu?",
        "init.aborted": "Afbrudt.",
        "init.cannot_save": "Kan ikke gemme: {exc}",
    },
}

YES_WORDS = frozenset({"y", "yes", "j", "ja"})


def _normalize(code: str | None) -> str | None:
    if not code:
        return None
    c = code.strip().lower().replace("-", "_")
    if c.startswith(("da", "danish")):
        return "da"
    if c.startswith(("en", "english")):
        return "en"
    return None


@lru_cache(maxsize=1)
def os_language() -> str:
    """The OS UI language as "da"/"en" (unknown languages -> English)."""
    if sys.platform == "win32":
        try:
            import ctypes

            langid = ctypes.windll.kernel32.GetUserDefaultUILanguage()  # type: ignore[attr-defined]
            return "da" if langid & 0x3FF == _LANG_DANISH else DEFAULT
        except (AttributeError, OSError):
            pass
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        if lang := _normalize(os.environ.get(var)):
            return lang
    try:
        return _normalize(locale.getlocale()[0]) or DEFAULT
    except ValueError:
        return DEFAULT


def current_language() -> str:
    return _normalize(os.environ.get(ENV_VAR)) or os_language()


def t(key: str, **kwargs: Any) -> str:
    """Translated text for `key`, formatted with `kwargs`."""
    lang = current_language()
    template = MESSAGES[lang].get(key) or MESSAGES[DEFAULT][key]
    return template.format(**kwargs) if kwargs else template
