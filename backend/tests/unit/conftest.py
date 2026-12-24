"""Unit-test fixtures: keep unit tests fast and independent of local Docker."""

from __future__ import annotations

from typing import Any

import pytest


class _FakeInvestigationRepo:
    def __init__(self) -> None:
        self._items: dict[str, dict[str, Any]] = {}

    def get(self, key: str) -> dict[str, Any] | None:
        val = self._items.get(key)
        return dict(val) if val is not None else None

    def put(self, key: str, state: dict[str, Any], *, ttl_seconds: int | None = None) -> None:
        self._items[key] = dict(state)

    def delete(self, key: str) -> None:
        self._items.pop(key, None)


@pytest.fixture(autouse=True)
def _stub_investigation_repo(monkeypatch: pytest.MonkeyPatch) -> _FakeInvestigationRepo:
    from sentinel_brief.correlate import build as correlate_build
    from sentinel_brief.agents import investigation_graph

    repo = _FakeInvestigationRepo()
    monkeypatch.setattr(investigation_graph, "get_investigation_repository", lambda: repo)
    monkeypatch.setattr(correlate_build, "get_investigation_repository", lambda: repo)
    monkeypatch.setattr(
        "sentinel_brief.agents.investigation_llm.investigation_llm_enabled",
        lambda: False,
    )
    return repo
