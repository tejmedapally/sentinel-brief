"""Deterministic attack timeline builder (Constitution III / T021).

Maps evidence events → time-ordered TimelineEntry ATT&CK tactics with real citations only.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime

from sentinel_brief.models import (
    Citation,
    CitationRefType,
    EvidenceEvent,
    SourceAlert,
    TimelineEntry,
    TimelinePhase,
)

# Event-name → default phase (overridden by raw_fields heuristics below).
_EVENT_PHASE: dict[str, TimelinePhase] = {
    "failed_logon": TimelinePhase.CREDENTIAL_ACCESS,
    "user_logon": TimelinePhase.INITIAL_ACCESS,
    "user_logoff": TimelinePhase.UNMAPPED,
    "process_create": TimelinePhase.EXECUTION,
    "process_access": TimelinePhase.CREDENTIAL_ACCESS,
    "service_create": TimelinePhase.PERSISTENCE,
    "service_delete": TimelinePhase.DEFENSE_EVASION,
    "network_connection": TimelinePhase.COMMAND_AND_CONTROL,
    "file_download": TimelinePhase.COLLECTION,
    "file_upload": TimelinePhase.EXFILTRATION,
    "file_share": TimelinePhase.COLLECTION,
    "file_view": TimelinePhase.DISCOVERY,
    "file_create": TimelinePhase.EXECUTION,
    "file_delete": TimelinePhase.DEFENSE_EVASION,
}


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _event_text(event: EvidenceEvent) -> str:
    parts = [event.event_name, str(event.raw_fields.get("process_name") or "")]
    for key in (
        "command_line",
        "parent_process",
        "service_name",
        "service_path",
        "target_process",
        "logon_type",
        "file_name",
        "user_agent",
    ):
        val = event.raw_fields.get(key)
        if val is not None:
            parts.append(str(val))
    return " ".join(parts).lower()


def _host_hint(event: EvidenceEvent) -> str | None:
    for key in ("hostname", "source_host", "dest_host", "src_host", "dst_host"):
        val = event.raw_fields.get(key)
        if val:
            return str(val)
    return None


def _user_hint(event: EvidenceEvent) -> str | None:
    for key in ("username", "user", "account"):
        val = event.raw_fields.get(key)
        if val:
            return str(val)
    return None


def assign_phase(event: EvidenceEvent) -> TimelinePhase:
    """Deterministic phase for a single event (no LLM)."""
    name = event.event_name.lower()
    blob = _event_text(event)
    raw = event.raw_fields

    if name == "process_access" and "lsass" in blob:
        return TimelinePhase.CREDENTIAL_ACCESS
    if name == "service_create" and ("psexesvc" in blob or "psexec" in blob):
        return TimelinePhase.LATERAL_MOVEMENT
    if name == "process_create":
        if any(tok in blob for tok in (" -enc", " -e ", "frombase64", "encodedcommand")):
            return TimelinePhase.DEFENSE_EVASION
        if "powershell" in blob or "cmd.exe" in blob or "wscript" in blob:
            return TimelinePhase.EXECUTION
        if "mimikatz" in blob or "procdump" in blob:
            return TimelinePhase.CREDENTIAL_ACCESS
    if name == "user_logon":
        logon = str(raw.get("logon_type") or "").lower()
        if logon in {"remote_interactive", "network", "remote"}:
            return TimelinePhase.LATERAL_MOVEMENT
        return TimelinePhase.INITIAL_ACCESS
    if name == "failed_logon":
        return TimelinePhase.CREDENTIAL_ACCESS
    if name == "network_connection":
        dst_port = raw.get("dst_port")
        try:
            port = int(dst_port) if dst_port is not None else None
        except (TypeError, ValueError):
            port = None
        if port in {22, 23, 3389, 445, 135, 139}:
            return TimelinePhase.LATERAL_MOVEMENT
        return TimelinePhase.COMMAND_AND_CONTROL
    if name == "file_upload":
        return TimelinePhase.EXFILTRATION
    if name in {"file_download", "file_share"}:
        return TimelinePhase.COLLECTION
    if name == "file_view":
        return TimelinePhase.DISCOVERY
    if name in {"file_delete", "service_delete"}:
        # Indicator removal / artifact cleanup maps to ATT&CK Defense Evasion.
        return TimelinePhase.DEFENSE_EVASION
    if name == "user_logoff":
        return TimelinePhase.UNMAPPED

    return _EVENT_PHASE.get(name, TimelinePhase.UNMAPPED)


def _citation_for_event(event: EvidenceEvent) -> Citation:
    return Citation(
        ref_type=CitationRefType.EVENT,
        ref_id=event.event_id,
        source_type=event.source_type,
        timestamp=_as_utc(event.timestamp),
        in_context_pad=event.in_context_pad,
    )


def _citation_for_alert(alert: SourceAlert) -> Citation | None:
    if alert.timestamp is None:
        return None
    return Citation(
        ref_type=CitationRefType.ALERT,
        ref_id=alert.alert_id,
        source_type=None,
        timestamp=_as_utc(alert.timestamp),
        in_context_pad=alert.in_context_pad,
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
    TimelinePhase.UNMAPPED: "unmapped activity",
}


def _process_lineage_hint(events: list[EvidenceEvent]) -> str:
    """Deterministic process parent→child hint from raw_fields (no LLM)."""
    pairs: list[str] = []
    seen: set[str] = set()
    for event in events:
        raw = event.raw_fields or {}
        parent = str(raw.get("parent_process") or "").strip()
        child = str(raw.get("process_name") or "").strip()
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


def _summarize_bucket(
    phase: TimelinePhase,
    events: list[EvidenceEvent],
) -> str:
    hosts = sorted({h for e in events if (h := _host_hint(e))})
    users = sorted({u for e in events if (u := _user_hint(e))})
    names = sorted({e.event_name for e in events})
    start = min(_as_utc(e.timestamp) for e in events)
    end = max(_as_utc(e.timestamp) for e in events)
    host_bit = f" on {', '.join(hosts[:3])}" if hosts else ""
    user_bit = f" involving {', '.join(users[:3])}" if users else ""
    span = (
        start.isoformat()
        if start == end
        else f"{start.isoformat()} → {end.isoformat()}"
    )
    base = (
        f"{phase.value.replace('_', ' ').title()}: "
        f"{len(events)} event(s) ({', '.join(names)}){host_bit}{user_bit} "
        f"[{span}]."
    )
    base += _process_lineage_hint(events)
    if phase == TimelinePhase.EXFILTRATION:
        has_egress = any(e.event_name == "network_connection" for e in events)
        if not has_egress:
            base += (
                " Cannot confirm external egress from network telemetry alone "
                "in this bucket; cloud/file upload evidence is cited as-is."
            )
    return base


def _executive_bucket(
    phase: TimelinePhase,
    events: list[EvidenceEvent],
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
    if phase == TimelinePhase.EXFILTRATION:
        has_egress = any(e.event_name == "network_connection" for e in events)
        if not has_egress:
            base += (
                " External egress is not confirmed from network telemetry alone."
            )
    return base


def build_timeline(
    *,
    incident_id: str,
    events: Sequence[EvidenceEvent],
    alerts: Sequence[SourceAlert] | None = None,
) -> list[TimelineEntry]:
    """
    Build a chronological, phase-collapsed timeline for one incident.

    - Every entry has ≥1 citation to real event_id / alert_id values from inputs.
    - Adjacent same-phase events collapse into one entry.
    - Empty input → empty timeline (calm empty state upstream).
    """
    if not incident_id or not str(incident_id).strip():
        raise ValueError("incident_id is required")
    if not events:
        return []

    ordered = sorted(events, key=lambda e: (_as_utc(e.timestamp), e.event_id))
    alerts_list = list(alerts or [])

    # One bucket per observed phase; narrative order = first event time in that phase.
    by_phase: dict[TimelinePhase, list[EvidenceEvent]] = {}
    for event in ordered:
        phase = assign_phase(event)
        by_phase.setdefault(phase, []).append(event)

    buckets = sorted(
        by_phase.items(),
        key=lambda item: (_as_utc(item[1][0].timestamp), item[0].value),
    )

    entries: list[TimelineEntry] = []
    for order, (phase, bucket_events) in enumerate(buckets):
        event_ids = {e.event_id for e in bucket_events}
        citations: list[Citation] = [_citation_for_event(e) for e in bucket_events]

        for alert in alerts_list:
            related = set(alert.related_event_ids)
            if related & event_ids:
                alert_cite = _citation_for_alert(alert)
                if alert_cite is not None:
                    citations.append(alert_cite)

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
                summary=_summarize_bucket(phase, bucket_events),
                executive_summary=_executive_bucket(phase, bucket_events),
                citations=unique,
            )
        )

    return entries
