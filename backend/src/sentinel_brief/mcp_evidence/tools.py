"""MCP evidence tool implementations per contracts/mcp-evidence-tools.md."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from langsmith import traceable

from sentinel_brief.attack.catalogue import get_attack_catalogue
from sentinel_brief.attack.stix_lookup import lookup_stix_technique
from sentinel_brief.correlate.entities import event_hosts, event_users
from sentinel_brief.correlate.graph import build_entity_graph, graph_slice
from sentinel_brief.ingest import EvidencePack
from sentinel_brief.mcp_evidence.store import get_evidence_pack
from sentinel_brief.models import EvidenceEvent, SourceType

_DEFAULT_SEARCH_LIMIT = 50


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _parse_optional_dt(value: str | None) -> datetime | None:
    if value is None or value == "":
        return None
    text = str(value).replace("Z", "+00:00")
    return _as_utc(datetime.fromisoformat(text))


def _event_hosts(event: EvidenceEvent) -> set[str]:
    return {host.lower() for host in event_hosts(event)}


def _event_usernames(event: EvidenceEvent) -> set[str]:
    return {user.lower() for user in event_users(event)}


def _event_blob(event: EvidenceEvent) -> str:
    parts = [event.event_id, event.event_name, event.source_type.value]
    for source in (event.canonical, event.raw_fields):
        for key, value in (source or {}).items():
            parts.append(f"{key}:{value}")
    return " ".join(parts).lower()


def _serialize_event(event: EvidenceEvent) -> dict[str, Any]:
    data = event.model_dump(mode="json")
    data.pop("note", None)
    if "raw_fields" in data and isinstance(data["raw_fields"], dict):
        data["raw_fields"].pop("note", None)
    if "canonical" in data and isinstance(data["canonical"], dict):
        data["canonical"].pop("note", None)
    return data


@traceable(name="mcp_search_events", run_type="tool")
def search_events(
    *,
    source_types: list[str] | None = None,
    host: str | None = None,
    username: str | None = None,
    time_start: str | None = None,
    time_end: str | None = None,
    text: str | None = None,
    limit: int | None = None,
    pack: EvidencePack | None = None,
) -> dict[str, Any]:
    """Filter primary evidence events. Returns `{ events: EvidenceEvent[] }`."""
    evidence = pack or get_evidence_pack()
    start = _parse_optional_dt(time_start)
    end = _parse_optional_dt(time_end)
    if start is not None and end is not None and end < start:
        raise ValueError("time_end must be >= time_start")

    type_filter: set[str] | None = None
    if source_types:
        type_filter = {str(t).strip().lower() for t in source_types if str(t).strip()}
        for t in type_filter:
            try:
                SourceType(t)
            except ValueError as exc:
                raise ValueError(f"Unknown source_type: {t}") from exc

    host_q = host.strip().lower() if host else None
    user_q = username.strip().lower() if username else None
    text_q = text.strip().lower() if text else None
    max_n = _DEFAULT_SEARCH_LIMIT if limit is None else max(0, int(limit))

    matched: list[EvidenceEvent] = []
    for event in evidence.events:
        if type_filter is not None and event.source_type.value not in type_filter:
            continue
        ts = _as_utc(event.timestamp)
        if start is not None and ts < start:
            continue
        if end is not None and ts > end:
            continue
        if host_q is not None and host_q not in _event_hosts(event):
            continue
        if user_q is not None and user_q not in _event_usernames(event):
            continue
        if text_q is not None and text_q not in _event_blob(event):
            continue
        matched.append(event)
        if len(matched) >= max_n:
            break

    return {"events": [_serialize_event(e) for e in matched]}


@traceable(name="mcp_get_event", run_type="tool")
def get_event(
    *,
    event_id: str,
    pack: EvidencePack | None = None,
) -> dict[str, Any]:
    """Return `{ event: EvidenceEvent }` or raise LookupError if missing."""
    if not event_id or not str(event_id).strip():
        raise ValueError("event_id is required")
    evidence = pack or get_evidence_pack()
    wanted = str(event_id).strip()
    for event in evidence.events:
        if event.event_id == wanted:
            return {"event": _serialize_event(event)}
    raise LookupError(f"Event not found: {wanted}")


@traceable(name="mcp_lookup_attack_technique", run_type="tool")
def lookup_attack_technique(*, technique_id: str) -> dict[str, Any]:
    """Look up a MITRE ATT&CK technique in the bundled local STIX catalogue."""
    tid = str(technique_id or "").strip().upper()
    if not tid:
        raise ValueError("technique_id is required")
    rec = lookup_stix_technique(tid)
    if rec is None:
        raise LookupError(f"ATT&CK technique not found in local catalogue: {tid}")
    catalogue = get_attack_catalogue()
    return {
        "technique": {
            "technique_id": rec["technique_id"],
            "name": rec["name"],
            "tactics": list(rec["tactics"]),
            "catalogue_version": rec.get("catalogue_version") or catalogue.version,
        }
    }


@traceable(name="mcp_get_graph_slice", run_type="tool")
def get_graph_slice(
    *,
    event_id: str | None = None,
    host: str | None = None,
    username: str | None = None,
    hops: int = 1,
    pack: EvidencePack | None = None,
) -> dict[str, Any]:
    """Return a bounded NetworkX slice around an event, host, or account."""
    evidence = pack or get_evidence_pack()
    graph = build_entity_graph(evidence.events, metadata=evidence.metadata)
    sliced = graph_slice(
        graph,
        event_id=event_id,
        host=host,
        username=username,
        hops=hops,
    )
    return {
        "nodes": sliced["nodes"],
        "edges": sliced["edges"],
        "events": [
            _serialize_event(event)
            for event in evidence.events
            if event.event_id in set(sliced["events"])
        ],
    }
