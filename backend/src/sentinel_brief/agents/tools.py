"""Read-only LangChain tool wrappers over in-process MCP evidence tools."""

from __future__ import annotations

import json
from typing import Any

from langchain_core.tools import BaseTool, tool

from sentinel_brief.guardrails.tool_guards import sanitize_tool_payload
from sentinel_brief.mcp_evidence import tools as mcp_tools

_MAX_TOOL_LIMIT = 20


def _dumps(payload: Any) -> str:
    return json.dumps(sanitize_tool_payload(payload), default=str)


@tool("search_events")
def tool_search_events(
    source_types: list[str] | None = None,
    host: str | None = None,
    username: str | None = None,
    time_start: str | None = None,
    time_end: str | None = None,
    text: str | None = None,
    limit: int = 10,
) -> str:
    """Search sanitized SIEM events by host, username, source_types, time range, or keyword text."""
    capped = max(1, min(int(limit or 10), _MAX_TOOL_LIMIT))
    try:
        res = mcp_tools.search_events(
            source_types=source_types,
            host=host,
            username=username,
            time_start=time_start,
            time_end=time_end,
            text=text,
            limit=capped,
        )
        return _dumps(res)
    except ValueError as exc:
        return _dumps({"error": str(exc), "events": []})


@tool("get_event")
def tool_get_event(event_id: str) -> str:
    """Fetch a single sanitized SIEM event record by exact event_id (e.g. EVT-0221)."""
    try:
        return _dumps(mcp_tools.get_event(event_id=event_id))
    except (LookupError, ValueError) as exc:
        return _dumps({"error": str(exc), "event": None})


@tool("list_alerts")
def tool_list_alerts(scenario_id: str | None = None) -> str:
    """List preserved source SIEM alerts, optionally filtered by scenario_id."""
    return _dumps(mcp_tools.list_alerts(scenario_id=scenario_id))


@tool("lookup_attack_technique")
def tool_lookup_attack_technique(technique_id: str) -> str:
    """Look up a MITRE ATT&CK technique (e.g. T1059.001) in the local STIX catalogue."""
    try:
        return _dumps(mcp_tools.lookup_attack_technique(technique_id=technique_id))
    except (LookupError, ValueError) as exc:
        return _dumps({"error": str(exc), "technique": None})


def get_chat_tools() -> list[BaseTool]:
    """Return read-only evidence tools bound to the chat LLM."""
    return [
        tool_search_events,
        tool_get_event,
        tool_list_alerts,
        tool_lookup_attack_technique,
    ]


def get_chat_tool_map() -> dict[str, BaseTool]:
    return {t.name: t for t in get_chat_tools()}
