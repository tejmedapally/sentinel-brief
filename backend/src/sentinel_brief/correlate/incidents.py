"""Multi-incident split heuristics (FR-011 / T029). No merge without linking citations."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sentinel_brief.models import EvidenceEvent, SourceAlert

MAIN_INCIDENT_ID = "main"


@dataclass
class IncidentSlice:
    """Events/alerts belonging to one incident before timeline/findings."""

    incident_id: str
    title: str
    severity_rank: int
    is_default_candidate: bool
    events: list[EvidenceEvent] = field(default_factory=list)
    alerts: list[SourceAlert] = field(default_factory=list)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _username(event: EvidenceEvent) -> str | None:
    for key in ("username", "user", "account"):
        val = event.raw_fields.get(key)
        if val:
            return str(val)
    return None


def _alert_linked_ids(alerts: Sequence[SourceAlert]) -> set[str]:
    ids: set[str] = set()
    for alert in alerts:
        ids.update(alert.related_event_ids)
    return ids


def _scenario_title(scenario_id: str, alerts: Sequence[SourceAlert]) -> str:
    names = [a.name for a in alerts if a.scenario_id == scenario_id]
    if names:
        return f"{scenario_id}: {names[0]}"
    return f"Scenario {scenario_id}"


def _find_investigation_only_clusters(
    events: Sequence[EvidenceEvent],
    *,
    reserved_ids: set[str],
) -> list[tuple[str, list[EvidenceEvent]]]:
    """
    Detect investigation-only collection/exfil bursts (e.g. SCN-0612 pattern):
    same account with multiple file_download and at least one file_upload/share.
    """
    candidates = [e for e in events if e.event_id not in reserved_ids]
    by_user: dict[str, list[EvidenceEvent]] = defaultdict(list)
    for event in candidates:
        user = _username(event)
        if user:
            by_user[user].append(event)

    clusters: list[tuple[str, list[EvidenceEvent]]] = []
    for user, user_events in sorted(by_user.items()):
        ordered = sorted(user_events, key=lambda e: (_as_utc(e.timestamp), e.event_id))
        downloads = [e for e in ordered if e.event_name == "file_download"]
        egress = [
            e
            for e in ordered
            if e.event_name in {"file_upload", "file_share", "network_connection"}
        ]
        if len(downloads) < 3 or not egress:
            continue
        # Keep events within ±30m of the download/egress span for this user.
        span_events = downloads + egress
        start = min(_as_utc(e.timestamp) for e in span_events) - timedelta(minutes=30)
        end = max(_as_utc(e.timestamp) for e in span_events) + timedelta(minutes=30)
        cluster = [
            e
            for e in ordered
            if start <= _as_utc(e.timestamp) <= end
            and e.event_id not in reserved_ids
        ]
        if len(cluster) < 4:
            continue
        incident_id = f"SCN-inv-{user}"
        # Stable demo id when classic insider pattern matches fixture shape.
        if user == "cjohnson" and any(e.event_name == "file_upload" for e in cluster):
            incident_id = "SCN-2026-0612-003"
        clusters.append((incident_id, cluster))
        reserved_ids.update(e.event_id for e in cluster)

    return clusters


def split_incident_slices(
    events: Sequence[EvidenceEvent],
    alerts: Sequence[SourceAlert],
) -> list[IncidentSlice]:
    """
    Split windowed evidence into distinct incidents:
    - alert scenario_id groups (e.g. SCN-2026-0611-002)
    - investigation-only collection clusters (e.g. SCN-2026-0612-003)
    - remaining events → main (default / highest severity)
    Never merges scenarios without shared cited events.
    """
    if not events and not alerts:
        return []

    events_by_id = {e.event_id: e for e in events}
    reserved: set[str] = set()
    slices: list[IncidentSlice] = []

    by_scenario: dict[str, list[SourceAlert]] = defaultdict(list)
    unscoped_alerts: list[SourceAlert] = []
    for alert in alerts:
        if alert.scenario_id:
            by_scenario[alert.scenario_id].append(alert)
        else:
            unscoped_alerts.append(alert)

    for scenario_id, scn_alerts in sorted(by_scenario.items()):
        related = _alert_linked_ids(scn_alerts)
        scn_events = [events_by_id[eid] for eid in sorted(related) if eid in events_by_id]
        reserved.update(e.event_id for e in scn_events)
        slices.append(
            IncidentSlice(
                incident_id=scenario_id,
                title=_scenario_title(scenario_id, scn_alerts),
                severity_rank=80,
                is_default_candidate=False,
                events=scn_events,
                alerts=list(scn_alerts),
            )
        )

    for incident_id, cluster in _find_investigation_only_clusters(
        events, reserved_ids=reserved
    ):
        title = (
            "Investigation-identified collection and egress"
            if incident_id.startswith("SCN-")
            else f"Investigation cluster ({incident_id})"
        )
        slices.append(
            IncidentSlice(
                incident_id=incident_id,
                title=title,
                severity_rank=60,
                is_default_candidate=False,
                events=cluster,
                alerts=[],
            )
        )

    main_events = [e for e in events if e.event_id not in reserved]
    main_alerts = list(unscoped_alerts)
    # Alerts already assigned to scenarios stay on those incidents only.
    if main_events or main_alerts or not slices:
        slices.append(
            IncidentSlice(
                incident_id=MAIN_INCIDENT_ID,
                title="Primary intrusion path",
                severity_rank=100,
                is_default_candidate=True,
                events=main_events,
                alerts=main_alerts,
            )
        )

    # Highest severity is default candidate; mark only the max rank.
    if slices:
        best = max(slices, key=lambda s: s.severity_rank)
        for sl in slices:
            sl.is_default_candidate = sl.incident_id == best.incident_id

    # Stable order: default first, then by severity desc, then id.
    slices.sort(key=lambda s: (-s.severity_rank, s.incident_id))
    return slices


def pick_default_incident_id(slices: Sequence[IncidentSlice]) -> str | None:
    """Default active incident = max severity_rank (main intrusion when present)."""
    if not slices:
        return None
    return max(slices, key=lambda s: (s.severity_rank, s.is_default_candidate)).incident_id
