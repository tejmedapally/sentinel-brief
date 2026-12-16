"""Lightweight workflow step records for demo / API (no notes or golden paths)."""

from __future__ import annotations

from typing import Any


def step(
    name: str,
    *,
    tools: list[str] | None = None,
    detail: str | None = None,
    counts: dict[str, int] | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {"node": name}
    if tools:
        record["tools"] = list(tools)
    if detail:
        record["detail"] = detail
    if counts:
        record["counts"] = {str(k): int(v) for k, v in counts.items()}
    return record


def summarize_trace(trace: list[dict[str, Any]]) -> str:
    if not trace:
        return ""
    return " → ".join(str(s.get("node") or "?") for s in trace)
