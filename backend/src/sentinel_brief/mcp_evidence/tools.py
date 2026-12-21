"""MCP evidence tool implementations per contracts/mcp-evidence-tools.md."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from langsmith import traceable

from sentinel_brief.attack.catalogue import get_attack_catalogue
from sentinel_brief.ingest import EvidencePack
from sentinel_brief.mcp_evidence.enrichment import query_enrichment_events
from sentinel_brief.mcp_evidence.store import get_evidence_pack
from sentinel_brief.models import EvidenceEvent, SourceAlert, SourceType
from sentinel_brief.observability.langsmith import redact_for_trace

_DEFAULT_SEARCH_LIMIT = 50
_HOST_KEYS = (
    "host",
    "hostname",
    "source_host",
    "dest_host",
    "src_host",
    "dst_host",
    "computer_name",
    "device_name",
)
_USER_KEYS = ("username", "user", "user_name", "account", "account_name")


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
    values: set[str] = set()
    for key in _HOST_KEYS:
        raw = event.raw_fields.get(key)
        if raw is not None and str(raw).strip():
            values.add(str(raw).strip().lower())
    return values


def _event_usernames(event: EvidenceEvent) -> set[str]:
    values: set[str] = set()
    for key in _USER_KEYS:
        raw = event.raw_fields.get(key)
        if raw is not None and str(raw).strip():
            values.add(str(raw).strip().lower())
    return values


def _event_blob(event: EvidenceEvent) -> str:
    parts = [event.event_id, event.event_name, event.source_type.value]
    for key, value in event.raw_fields.items():
        parts.append(f"{key}:{value}")
    return " ".join(parts).lower()


def _serialize_event(event: EvidenceEvent) -> dict[str, Any]:
    data = event.model_dump(mode="json")
    data.pop("note", None)
    if "raw_fields" in data and isinstance(data["raw_fields"], dict):
        data["raw_fields"].pop("note", None)
    return data


def _serialize_alert(alert: SourceAlert) -> dict[str, Any]:
    data = alert.model_dump(mode="json")
    data.pop("note", None)
    return data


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


def list_alerts(
    *,
    scenario_id: str | None = None,
    pack: EvidencePack | None = None,
) -> dict[str, Any]:
    """Return preserved alerts `{ alerts: SourceAlert[] }` (optional scenario filter)."""
    evidence = pack or get_evidence_pack()
    alerts = evidence.alerts
    if scenario_id is not None and str(scenario_id).strip():
        sid = str(scenario_id).strip()
        alerts = [a for a in alerts if a.scenario_id == sid]
    return {"alerts": [_serialize_alert(a) for a in alerts]}


@traceable(
    name="query_siem_enrichment",
    run_type="tool",
    process_inputs=redact_for_trace,
    process_outputs=redact_for_trace,
)
def query_siem_enrichment(
    *,
    reason: str,
    gap_id: str | None = None,
    hosts: list[str] | None = None,
    source_types: list[str] | None = None,
    time_start: str | None = None,
    time_end: str | None = None,
    pack: EvidencePack | None = None,
) -> dict[str, Any]:
    """
    Query enrichment mock for a coverage gap (T060).

    Returns `{ events, notice }` with events marked retrieval=enrichment.
    Does not read golden data or `note` fields. `pack` reserved for future
    window-aware primary merge; mock path uses enrichment JSON only.
    """
    _ = pack
    _parse_optional_dt(time_start)
    _parse_optional_dt(time_end)
    return query_enrichment_events(
        reason=reason,
        gap_id=gap_id,
        hosts=hosts,
        source_types=source_types,
        time_start=time_start,
        time_end=time_end,
    )


def lookup_attack_technique(*, technique_id: str) -> dict[str, Any]:
    """Look up a MITRE ATT&CK technique in the bundled local STIX catalogue."""
    tid = str(technique_id or "").strip().upper()
    if not tid:
        raise ValueError("technique_id is required")
    catalogue = get_attack_catalogue()
    rec = catalogue.get(tid)
    if rec is None:
        raise LookupError(f"ATT&CK technique not found in local catalogue: {tid}")
    return {
        "technique": {
            "technique_id": rec.technique_id,
            "name": rec.name,
            "tactics": list(rec.tactics),
            "catalogue_version": catalogue.version,
        }
    }
