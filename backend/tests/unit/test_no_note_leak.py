"""Redaction audit: API/tool payloads must not leak `note` or golden paths (T068)."""

from __future__ import annotations

from sentinel_brief.config import get_settings
from sentinel_brief.correlate.build import build_investigation, state_to_api_dict
from sentinel_brief.guardrails.tool_guards import sanitize_tool_payload
from sentinel_brief.mcp_evidence.tools import search_events
from sentinel_brief.observability.langsmith import (
    configure_langsmith,
    get_langsmith_client,
    langsmith_enabled,
    redact_for_trace,
)


def _walk_notes(obj: object, path: str = "$") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_s = str(key)
            here = f"{path}.{key_s}"
            if key_s.lower() == "note":
                hits.append(here)
            hits.extend(_walk_notes(value, here))
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            hits.extend(_walk_notes(value, f"{path}[{i}]"))
    return hits


def test_investigation_api_dict_has_no_note() -> None:
    state = build_investigation(user_id="note-audit")
    payload = state_to_api_dict(state)
    assert _walk_notes(payload) == []


def test_search_tool_payload_has_no_note_or_golden() -> None:
    result = search_events(limit=5)
    assert _walk_notes(result) == []
    redacted = redact_for_trace(
        {
            "note": "secret annotation",
            "path": "evals/golden/origins.json",
            "events": result.get("events"),
        }
    )
    assert redacted["note"] == "[redacted]"
    assert redacted["path"] == "[redacted:golden-path]"


def test_langsmith_stays_off_without_api_key(monkeypatch) -> None:
    monkeypatch.setenv("LANGSMITH_API_KEY", "")
    get_settings.cache_clear()
    get_langsmith_client.cache_clear()
    try:
        assert langsmith_enabled() is False
        assert configure_langsmith(force=True) is False
    finally:
        get_settings.cache_clear()
        get_langsmith_client.cache_clear()


def test_sanitize_tool_payload_strips_note() -> None:
    dirty = {"note": "author hint", "event_id": "EVT-1", "nested": {"note": "x"}}
    clean = sanitize_tool_payload(dirty)
    assert "note" not in clean
    assert "note" not in clean.get("nested", {})
