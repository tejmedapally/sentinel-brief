"""Deterministic attack timeline builder (Constitution III / T021).

Maps evidence events → time-ordered TimelineEntry ATT&CK tactics with real citations only.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from sentinel_brief.attack.behaviors import phase_for_event
from sentinel_brief.correlate.entities import (
    event_hosts,
    event_users,
    field_text,
    parse_networks,
)
from sentinel_brief.detect.hits import HitIndex
from sentinel_brief.models import (
    Citation,
    CitationRefType,
    EvidenceEvent,
    ExfiltrationStatus,
    TimelineEntry,
    TimelinePhase,
)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _host_hint(event: EvidenceEvent) -> str | None:
    hosts = event_hosts(event)
    return hosts[0] if hosts else None


def _user_hint(event: EvidenceEvent) -> str | None:
    users = event_users(event)
    return users[0] if users else None


def assign_phase(
    event: EvidenceEvent,
    *,
    metadata: dict[str, Any] | None = None,
    hits: HitIndex | None = None,
) -> TimelinePhase:
    """Deterministic ATT&CK tactic for a single event (no LLM)."""
    networks = parse_networks((metadata or {}).get("known_internal_subnets"))
    return phase_for_event(event, networks=networks, hits=hits)


def _citation_for_event(event: EvidenceEvent) -> Citation:
    return Citation(
        ref_type=CitationRefType.EVENT,
        ref_id=event.event_id,
        source_type=event.source_type,
        timestamp=_as_utc(event.timestamp),
    )


_PHASE_EXEC_NOUN: dict[TimelinePhase, str] = {
    TimelinePhase.RECONNAISSANCE: "reconnaissance",
    TimelinePhase.RESOURCE_DEVELOPMENT: "resource development",
    TimelinePhase.INITIAL_ACCESS: "initial access",
    TimelinePhase.EXECUTION: "execution",
    TimelinePhase.PERSISTENCE: "persistence",
    TimelinePhase.PRIVILEGE_ESCALATION: "privilege escalation",
    TimelinePhase.DEFENSE_EVASION: "defense evasion",
    TimelinePhase.CREDENTIAL_ACCESS: "credential access",
    TimelinePhase.DISCOVERY: "discovery",
    TimelinePhase.LATERAL_MOVEMENT: "lateral movement",
    TimelinePhase.COLLECTION: "collection",
    TimelinePhase.EXFILTRATION: "exfiltration",
    TimelinePhase.COMMAND_AND_CONTROL: "command and control",
    TimelinePhase.IMPACT: "impact",
    TimelinePhase.UNMAPPED: "cited chain activity with no ATT&CK technique evidenced",
}


def _process_lineage_hint(events: list[EvidenceEvent]) -> str:
    """Deterministic process parent→child hint from raw_fields (no LLM)."""
    pairs: list[str] = []
    seen: set[str] = set()
    for event in events:
        parent = field_text(event, "parent_process")
        child = field_text(event, "process_name")
        if not parent and not child:
            continue
        if parent and child:
            bit = f"{parent} → {child}"
        else:
            bit = parent or child
        key = bit.lower()
        if key in seen:
            continue
        seen.add(key)
        pairs.append(bit)
        if len(pairs) >= 2:
            break
    if not pairs:
        return ""
    return f" Notable process lineage: {'; '.join(pairs)}."


def _format_utc_clock(dt: datetime) -> str:
    stamp = _as_utc(dt)
    return f"{stamp.strftime('%b')} {stamp.day}, {stamp.strftime('%H:%M')} UTC"


def _format_utc_span(start: datetime, end: datetime) -> str:
    start_utc = _as_utc(start)
    end_utc = _as_utc(end)
    if start_utc == end_utc:
        return _format_utc_clock(start_utc)
    if start_utc.date() == end_utc.date():
        return f"{_format_utc_clock(start_utc)}–{end_utc.strftime('%H:%M')} UTC"
    return f"{_format_utc_clock(start_utc)} to {_format_utc_clock(end_utc)}"


def _summarize_bucket(
    phase: TimelinePhase,
    events: list[EvidenceEvent],
    exfiltration: ExfiltrationStatus | None,
) -> str:
    hosts = sorted({h for e in events if (h := _host_hint(e))})
    users = sorted({u for e in events if (u := _user_hint(e))})
    start = min(_as_utc(e.timestamp) for e in events)
    end = max(_as_utc(e.timestamp) for e in events)
    host_bit = f" on {', '.join(hosts[:3])}" if hosts else ""
    user_bit = f" involving {', '.join(users[:3])}" if users else ""
    phase_name = phase.value.replace("_", " ")
    event_word = "event" if len(events) == 1 else "events"
    base = (
        f"{phase_name.capitalize()} activity includes {len(events)} cited "
        f"{event_word}{host_bit}{user_bit} ({_format_utc_span(start, end)})."
    )
    base += _process_lineage_hint(events)
    if phase == TimelinePhase.EXFILTRATION and exfiltration != ExfiltrationStatus.CONFIRMED:
        base += (
            " Cannot confirm external egress: only one log source records this activity, "
            "so the upload evidence is cited as-is."
        )
    return base


def _executive_bucket(
    phase: TimelinePhase,
    events: list[EvidenceEvent],
    exfiltration: ExfiltrationStatus | None,
) -> str:
    """Board-oriented sentence from the same hosts/users/sources/counts (no LLM)."""
    hosts = sorted({h for e in events if (h := _host_hint(e))})
    users = sorted({u for e in events if (u := _user_hint(e))})
    sources = sorted({e.source_type.value for e in events})
    noun = _PHASE_EXEC_NOUN.get(phase, phase.value.replace("_", " "))
    n = len(events)

    scope_parts: list[str] = []
    if users:
        scope_parts.append(f"involving {', '.join(users[:2])}")
    if hosts:
        scope_parts.append(f"on {', '.join(hosts[:2])}")
    scope = f" {' '.join(scope_parts)}" if scope_parts else ""

    src = f" across {', '.join(sources[:3])}" if sources else ""
    evt = "event" if n == 1 else "events"
    base = (
        f"Evidence indicates {noun}{scope} "
        f"({n} cited {evt}{src})."
    )
    base += _process_lineage_hint(events)
    if phase == TimelinePhase.EXFILTRATION and exfiltration != ExfiltrationStatus.CONFIRMED:
        base += " External egress is not confirmed by a second log source."
    return base


def build_timeline(
    *,
    incident_id: str,
    events: Sequence[EvidenceEvent],
    metadata: dict[str, Any] | None = None,
    hits: HitIndex | None = None,
    exfiltration: ExfiltrationStatus | None = None,
) -> list[TimelineEntry]:
    """
    Build a chronological, phase-collapsed timeline for one incident.

    - Every entry has ≥1 citation to real event_id values from inputs.
    - Adjacent same-phase events collapse into one entry.
    - Empty input → empty timeline (calm empty state upstream).
    """
    if not incident_id or not str(incident_id).strip():
        raise ValueError("incident_id is required")
    if not events:
        return []

    ordered = sorted(events, key=lambda e: (_as_utc(e.timestamp), e.event_id))

    # One bucket per observed phase; narrative order = first event time in that phase.
    by_phase: dict[TimelinePhase, list[EvidenceEvent]] = {}
    for event in ordered:
        phase = assign_phase(event, metadata=metadata, hits=hits)
        by_phase.setdefault(phase, []).append(event)

    buckets = sorted(
        by_phase.items(),
        key=lambda item: (_as_utc(item[1][0].timestamp), item[0].value),
    )

    entries: list[TimelineEntry] = []
    for order, (phase, bucket_events) in enumerate(buckets):
        citations: list[Citation] = [_citation_for_event(e) for e in bucket_events]

        seen: set[tuple[str, str]] = set()
        unique: list[Citation] = []
        for cite in citations:
            key = (cite.ref_type.value, cite.ref_id)
            if key in seen:
                continue
            seen.add(key)
            unique.append(cite)

        entries.append(
            TimelineEntry(
                incident_id=incident_id,
                order=order,
                phase=phase,
                summary=_summarize_bucket(phase, bucket_events, exfiltration),
                executive_summary=_executive_bucket(phase, bucket_events, exfiltration),
                citations=unique,
            )
        )

    return entries
