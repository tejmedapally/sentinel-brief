"""Look up any event in the pack and say whether it belongs to the incident."""

from __future__ import annotations

from typing import Any

from sentinel_brief.correlate.entities import event_hosts, field_text
from sentinel_brief.models import EvidenceEvent


def describe_event(
    event: EvidenceEvent,
    investigation: dict[str, Any],
) -> dict[str, Any]:
    """
    Event fields plus its place in the built investigation.

    Every correlated event is cited on the timeline, so a timeline citation is
    what makes an event part of the incident.
    """
    active = investigation.get("active_incident_id")
    phase = None
    for incident in investigation.get("incidents") or []:
        if incident["incident_id"] != active:
            continue
        for entry in incident["timeline"]:
            if any(cite["ref_id"] == event.event_id for cite in entry["citations"]):
                phase = entry["phase"]
                break
    return {
        "event": event.model_dump(mode="json"),
        "in_incident": phase is not None,
        "phase": phase,
        "detections": [
            row
            for row in investigation.get("detections") or []
            if row["event_id"] == event.event_id
        ],
    }


def _account(event: EvidenceEvent) -> str:
    for key in ("username", "user", "account"):
        text = field_text(event, key)
        if text:
            return text
    return ""


def _detail(event: EvidenceEvent) -> str:
    """A short line from fields the log actually recorded."""
    for key in (
        "process_name",
        "file_name",
        "bucket",
        "dst_ip",
        "dest_ip",
        "dest_host",
        "result",
    ):
        text = field_text(event, key)
        if text:
            return text
    return ""


def _search_text(event: EvidenceEvent, hosts: list[str], account: str) -> str:
    parts = [event.event_id, event.source_type, event.event_name, account, *hosts]
    for value in event.raw_fields.values():
        if value is not None and value != "":
            parts.append(str(value))
    return " ".join(parts).lower()


def list_events(
    events: list[EvidenceEvent],
    investigation: dict[str, Any],
) -> dict[str, Any]:
    """
    Every pack event in time order, marked the same way the summary counts them.

    Linked means the active incident timeline cites the event. Flagged means a
    detector hit it and the timeline does not cite it.
    """
    phases: dict[str, str] = {}
    active = investigation.get("active_incident_id")
    for incident in investigation.get("incidents") or []:
        if incident["incident_id"] != active:
            continue
        for entry in incident.get("timeline") or []:
            for cite in entry.get("citations") or []:
                phases.setdefault(cite["ref_id"], entry["phase"])
    flagged = {row["event_id"] for row in investigation.get("detections") or []}
    rows = []
    for event in sorted(events, key=lambda item: (item.timestamp, item.event_id)):
        hosts = event_hosts(event)
        account = _account(event)
        if event.event_id in phases:
            status = "linked"
        elif event.event_id in flagged:
            status = "flagged"
        else:
            status = "clear"
        rows.append(
            {
                "event_id": event.event_id,
                "timestamp": event.timestamp.isoformat(),
                "source_type": str(event.source_type),
                "event_name": event.event_name,
                "host": ", ".join(hosts),
                "account": account,
                "detail": _detail(event),
                "status": status,
                "phase": phases.get(event.event_id),
                "search": _search_text(event, hosts, account),
            }
        )
    return {
        "events": rows,
        "counts": {
            "total": len(rows),
            "linked": sum(1 for row in rows if row["status"] == "linked"),
            "flagged": sum(1 for row in rows if row["status"] == "flagged"),
            "clear": sum(1 for row in rows if row["status"] == "clear"),
        },
    }
