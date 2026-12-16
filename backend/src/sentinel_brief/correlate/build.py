"""Investigation build — thin wrapper over the investigation LangGraph."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sentinel_brief.agents.investigation_graph import (
    InvestigationBuildResult,
    _cache_key,
    run_investigation_graph,
    state_to_api_dict,
)
from sentinel_brief.models import InvestigationState
from sentinel_brief.storage.factory import get_investigation_repository

__all__ = [
    "InvestigationBuildResult",
    "build_investigation",
    "build_investigation_with_trace",
    "get_cached_investigation",
    "get_cached_api_dict",
    "state_to_api_dict",
]


def build_investigation_with_trace(
    *,
    user_id: str,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
    context_pad_minutes: int | None = None,
) -> InvestigationBuildResult:
    """Run ingest→correlate→ATT&CK→SIEM enrich→persist graph; return state + trace."""
    return run_investigation_graph(
        user_id=user_id,
        window_start=window_start,
        window_end=window_end,
        context_pad_minutes=context_pad_minutes,
    )


def build_investigation(
    *,
    user_id: str,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
    context_pad_minutes: int | None = None,
) -> InvestigationState:
    """Load pack through the agentic investigation workflow and cache state."""
    return build_investigation_with_trace(
        user_id=user_id,
        window_start=window_start,
        window_end=window_end,
        context_pad_minutes=context_pad_minutes,
    ).state


def get_cached_api_dict(
    *,
    user_id: str,
    incident_id: str | None = None,
) -> dict[str, Any] | None:
    """
    Full cached API payload including optional workflow_trace.
    Handles active-incident switch without dropping the trace.
    """
    repo = get_investigation_repository()
    raw = repo.get(_cache_key(user_id))
    if raw is None:
        return None

    payload = dict(raw)
    workflow_trace = payload.pop("workflow_trace", None)

    if "alerts" in payload and "all_alerts" not in payload:
        payload["all_alerts"] = payload.pop("alerts")
    else:
        payload.pop("alerts", None)

    state = InvestigationState.model_validate(payload)
    if incident_id and state.incidents:
        ids = {i.incident_id for i in state.incidents}
        if incident_id not in ids:
            raise ValueError(f"Unknown incident_id: {incident_id}")
        if state.active_incident_id != incident_id:
            state = state.model_copy(update={"active_incident_id": incident_id})
            out = state_to_api_dict(state)
            if workflow_trace is not None:
                out["workflow_trace"] = workflow_trace
            repo.put(_cache_key(user_id), out, ttl_seconds=60 * 60 * 8)
            return out

    out = state_to_api_dict(state)
    if workflow_trace is not None:
        out["workflow_trace"] = workflow_trace
    return out


def get_cached_investigation(
    *,
    user_id: str,
    incident_id: str | None = None,
) -> InvestigationState | None:
    """Load cached state; optionally switch active incident without rebuild."""
    api = get_cached_api_dict(user_id=user_id, incident_id=incident_id)
    if api is None:
        return None
    payload = dict(api)
    payload.pop("workflow_trace", None)
    if "alerts" in payload and "all_alerts" not in payload:
        payload["all_alerts"] = payload.pop("alerts")
    else:
        payload.pop("alerts", None)
    return InvestigationState.model_validate(payload)
