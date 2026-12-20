"""i18n: sprogvalg (env > OS) og at begge kataloger har samme nøgler."""

from __future__ import annotations

import io

import pytest

from winegresscheck import cli, i18n


def test_catalogs_have_same_keys():
    assert set(i18n.MESSAGES["da"]) == set(i18n.MESSAGES["en"])


def test_env_override_english(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(i18n.ENV_VAR, "en")
    assert i18n.t("guard.ip", ip="8.8.8.8") == "IP 8.8.8.8 is not in the allowlist"


def test_falls_back_to_os_language(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv(i18n.ENV_VAR)
    monkeypatch.setattr(i18n, "os_language", lambda: "en")
    assert i18n.current_language() == "en"
    monkeypatch.setenv(i18n.ENV_VAR, "xx")  # ukendt -> OS-sprog
    assert i18n.current_language() == "en"


@pytest.mark.parametrize(("code", "lang"), [("da_DK", "da"), ("Danish_Denmark", "da"),
                                            ("en-US", "en"), ("de_DE", None), (None, None)])
def test_normalize(code, lang):
    assert i18n._normalize(code) == lang


def test_os_language_returns_supported():
    i18n.os_language.cache_clear()
    assert i18n.os_language() in i18n.SUPPORTED


def test_init_prompts_in_english(tmp_path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(i18n.ENV_VAR, "en")
    target = tmp_path / "p.yaml"
    answers = iter(["127.0.0.1", "", "", "", str(target), "y"])
    prompts: list[str] = []
    monkeypatch.setattr("builtins.input", lambda p="": prompts.append(p) or next(answers))
    monkeypatch.setattr(cli, "probe", lambda *a, **k: (_ for _ in ()).throw(AssertionError))
    monkeypatch.setattr(cli, "run", lambda args: cli.Report())
    out = io.StringIO()
    assert cli.main(["--init"], out=out) == 0
    assert prompts[0].startswith("Allowed IPs/CIDR") and prompts[-1].endswith("(y/n) [n]: ")
    assert "Saved:" in out.getvalue() and "Result: OK" in out.getvalue()
