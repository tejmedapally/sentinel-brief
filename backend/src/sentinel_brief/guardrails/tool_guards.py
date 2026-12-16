"""Sanitize tool / LLM payloads — strip notes, secrets, golden paths (T044)."""

from __future__ import annotations

import re
from typing import Any

_SECRET_KEY = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|authorization|bearer|credential|jwt)",
    re.IGNORECASE,
)
_GOLDEN_PATH = re.compile(r"(?:^|[/\\])evals[/\\]golden(?:[/\\]|$)", re.IGNORECASE)
_STRIP_KEYS = frozenset({"note", "notes", "annotation", "developer_note"})


def sanitize_tool_payload(value: Any) -> Any:
    """
    Recursively remove note-like keys, secret-looking fields, and golden paths.
    Used before tool results enter prompts or traces.
    """
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if key_str.lower() in _STRIP_KEYS or _SECRET_KEY.search(key_str):
                continue
            if isinstance(item, str) and _GOLDEN_PATH.search(item):
                out[key_str] = "[redacted:golden-path]"
            else:
                out[key_str] = sanitize_tool_payload(item)
        return out
    if isinstance(value, list):
        return [sanitize_tool_payload(v) for v in value]
    if isinstance(value, str) and _GOLDEN_PATH.search(value):
        return "[redacted:golden-path]"
    return value
