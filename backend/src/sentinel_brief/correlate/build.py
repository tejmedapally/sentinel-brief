"""Investigation build — thin wrapper over the investigation LangGraph."""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from sentinel_brief.agents.investigation_graph import (
    InvestigationBuildResult,
    _cache_key,
    run_investigation_graph,
    state_to_api_dict,
)
from sentinel_brief.models import InvestigationState
from sentinel_brief.packs import load_pack_by_name, resolve_pack_name, use_pack
from sentinel_brief.storage import get_investigation_repository

__all__ = [
    "InvestigationBuildResult",
    "build_investigation",
    "build_investigation_with_trace",
    "get_cached_investigation",
    "get_cached_api_dict",
    "load_or_build_api_dict",
    "state_to_api_dict",
]


def build_investigation_with_trace(
    *,
    user_id: str,
    pack_name: str | None = None,
) -> InvestigationBuildResult:
    """Run ingest→parse→correlate→ATT&CK→persist graph over every pack event."""
    with use_pack(pack_name) as selected:
        return run_investigation_graph(user_id=user_id, pack_name=selected)


def build_investigation(
    *,
    user_id: str,
    pack_name: str | None = None,
) -> InvestigationState:
    """Load pack through the agentic investigation workflow and cache state."""
    return build_investigation_with_trace(user_id=user_id, pack_name=pack_name).state


def _drop_context_pad(value: Any) -> None:
    if isinstance(value, dict):
        value.pop("in_context_pad", None)
        for nested in value.values():
            _drop_context_pad(nested)
    elif isinstance(value, list):
        for item in value:
            _drop_context_pad(item)


def _strip_legacy_fields(payload: dict[str, Any]) -> None:
    """Drop fields from earlier extra-scope builds so cached state still validates."""
    payload.pop("enrichment_notice", None)
    payload.pop("alerts", None)
    payload.pop("all_alerts", None)
    payload.pop("context_pad_minutes", None)
    payload.pop("query_start", None)
    payload.pop("query_end", None)
    _drop_context_pad(payload)
    for incident in payload.get("incidents") or []:
        if not isinstance(incident, dict):
            continue
        incident.pop("alert_ids", None)
        for gap in incident.get("gaps") or []:
            if isinstance(gap, dict):
                gap.pop("enrichment_attempted", None)
                gap.pop("enrichment_outcome", None)


def _cache_matches_pack(payload: dict[str, Any], pack_name: str) -> bool:
    pack = load_pack_by_name(pack_name)
    return (
        payload.get("pack_sha256") == pack.file_sha256
        and payload.get("pack_name") == pack.path.name
    )


def get_cached_api_dict(
    *,
    user_id: str,
    pack_name: str | None = None,
) -> dict[str, Any] | None:
    """Full cached API payload including optional workflow_trace."""
    selected = resolve_pack_name(pack_name)
    repo = get_investigation_repository()
    raw = repo.get(_cache_key(user_id, selected))
    if raw is None:
        return None

    payload = dict(raw)
    if not _cache_matches_pack(payload, selected):
        return None

    workflow_trace = payload.pop("workflow_trace", None)
    _strip_legacy_fields(payload)

    try:
        state = InvestigationState.model_validate(payload)
    except ValidationError:
        return None

    out = state_to_api_dict(state)
    if workflow_trace is not None:
        out["workflow_trace"] = workflow_trace
    return out


def get_cached_investigation(
    *,
    user_id: str,
    pack_name: str | None = None,
) -> InvestigationState | None:
    """Load cached investigation state for the selected pack."""
    api = get_cached_api_dict(user_id=user_id, pack_name=pack_name)
    if api is None:
        return None
    payload = dict(api)
    payload.pop("workflow_trace", None)
    _strip_legacy_fields(payload)
    return InvestigationState.model_validate(payload)


def load_or_build_api_dict(
    *,
    user_id: str,
    pack_name: str | None = None,
) -> dict[str, Any]:
    """Return the cached investigation for this pack, building only when missing or stale."""
    selected = resolve_pack_name(pack_name)
    with use_pack(selected):
        cached = get_cached_api_dict(user_id=user_id, pack_name=selected)
        if cached is not None:
            return cached
        build_investigation_with_trace(user_id=user_id, pack_name=selected)
        built = get_cached_api_dict(user_id=user_id, pack_name=selected)
        if built is None:
            raise ValueError("Investigation build did not produce cached state")
        return built
