"""Rule-based MCP retrieve for chat questions (offline-friendly tool use)."""

from __future__ import annotations

from typing import Any

from langsmith import traceable

from sentinel_brief.mcp_evidence.tools import get_event, list_alerts, search_events


@traceable(name="chat_retrieve_mcp", run_type="tool")
def retrieve_for_question(
    *,
    question: str,
    incident_id: str,
    context: dict[str, Any],
) -> dict[str, Any]:
    """
    Call MCP evidence tools based on question keywords.
    Returns tool_calls log + merged snippets for the synthesise step.
    """
    q = question.lower()
    tool_calls: list[dict[str, Any]] = []
    snippets: list[dict[str, Any]] = []

    # Always list alerts when provenance/alert/origin asked, else light search
    if any(k in q for k in ("alert", "provenance", "origin", "source")):
        result = list_alerts()
        tool_calls.append({"tool": "list_alerts", "args": {}, "count": len(result.get("alerts") or [])})
        snippets.append({"tool": "list_alerts", "alerts": (result.get("alerts") or [])[:5]})

    if any(k in q for k in ("host", "account", "blast", "compromised", "foothold")):
        # Prefer hosts/accounts from blast in context; search by first host
        blast = (context.get("incident") or {}).get("blast_radius") or []
        host = next((b.get("value") for b in blast if b.get("kind") == "host"), None)
        user = next((b.get("value") for b in blast if b.get("kind") == "account"), None)
        args: dict[str, Any] = {"limit": 8}
        if host:
            args["host"] = host
        elif user:
            args["username"] = user
        result = search_events(**args)
        tool_calls.append(
            {"tool": "search_events", "args": args, "count": len(result.get("events") or [])}
        )
        snippets.append({"tool": "search_events", "events": (result.get("events") or [])[:5]})

    if any(k in q for k in ("timeline", "initial access", "exfil", "technique", "att&ck", "mitre")):
        # Pull a few cited events via get_event
        allowed = context.get("allowed_citations") or []
        fetched = 0
        events: list[dict[str, Any]] = []
        for item in allowed:
            if not isinstance(item, dict):
                continue
            if str(item.get("ref_type")) != "event":
                continue
            eid = str(item.get("ref_id") or "")
            if not eid:
                continue
            try:
                got = get_event(event_id=eid)
                events.append(got.get("event") or {})
                tool_calls.append({"tool": "get_event", "args": {"event_id": eid}, "count": 1})
                fetched += 1
            except LookupError:
                tool_calls.append(
                    {"tool": "get_event", "args": {"event_id": eid}, "count": 0, "error": "not_found"}
                )
            if fetched >= 3:
                break
        if events:
            snippets.append({"tool": "get_event", "events": events})

    # Default light search if nothing matched
    if not tool_calls:
        result = search_events(limit=5)
        tool_calls.append(
            {"tool": "search_events", "args": {"limit": 5}, "count": len(result.get("events") or [])}
        )
        snippets.append({"tool": "search_events", "events": (result.get("events") or [])[:5]})

    return {
        "incident_id": incident_id,
        "tool_calls": tool_calls,
        "snippets": snippets,
    }
