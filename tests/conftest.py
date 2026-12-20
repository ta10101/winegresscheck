"""Fast testsprog (dansk), uafhængigt af maskinens OS-sprog."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _lang_da(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WINEGRESSCHECK_LANG", "da")
