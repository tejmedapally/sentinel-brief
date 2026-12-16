"""Alert passthrough + finding origin labeling (FR-009 / FR-010 / T028)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime

from sentinel_brief.models import (
    Citation,
    CitationRefType,
    EvidenceEvent,
    Finding,
    FindingConfidence,
    FindingOrigin,
    SourceAlert,
    TimelineEntry,
)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _alert_event_ids(alerts: Sequence[SourceAlert]) -> set[str]:
    ids: set[str] = set()
    for alert in alerts:
        ids.update(alert.related_event_ids)
    return ids


def origin_for_event_ids(
    event_ids: set[str],
    *,
    alerts: Sequence[SourceAlert],
) -> FindingOrigin:
    """
    Label origin from overlap with source-alert related events.
    Never fabricates alerts; never rewrites alert_id.
    """
    if not event_ids:
        return FindingOrigin.INVESTIGATION
    covered = event_ids & _alert_event_ids(alerts)
    if not covered:
        return FindingOrigin.INVESTIGATION
    if covered == event_ids:
        return FindingOrigin.SOURCE_SYSTEM
    return FindingOrigin.BOTH


def _citation_event(event: EvidenceEvent) -> Citation:
    return Citation(
        ref_type=CitationRefType.EVENT,
        ref_id=event.event_id,
        source_type=event.source_type,
        timestamp=_as_utc(event.timestamp),
        in_context_pad=event.in_context_pad,
    )


def _citation_alert(alert: SourceAlert) -> Citation | None:
    if alert.timestamp is None:
        return None
    return Citation(
        ref_type=CitationRefType.ALERT,
        ref_id=alert.alert_id,
        source_type=None,
        timestamp=_as_utc(alert.timestamp),
        in_context_pad=alert.in_context_pad,
    )


def preserve_alerts(alerts: Sequence[SourceAlert]) -> list[SourceAlert]:
    """Return alerts unchanged (identity/severity/related events preserved)."""
    return list(alerts)


def build_findings_for_incident(
    *,
    incident_id: str,
    events: Sequence[EvidenceEvent],
    alerts: Sequence[SourceAlert],
    timeline: Sequence[TimelineEntry],
) -> list[Finding]:
    """
    Build findings from source alerts (passthrough) + timeline phases.
    Origin reflects alert overlap on cited events.
    """
    events_by_id = {e.event_id: e for e in events}
    findings: list[Finding] = []

    for alert in alerts:
        citations: list[Citation] = []
        alert_cite = _citation_alert(alert)
        if alert_cite is not None:
            citations.append(alert_cite)
        for eid in alert.related_event_ids:
            ev = events_by_id.get(eid)
            if ev is not None:
                citations.append(_citation_event(ev))
        if not citations:
            continue
        findings.append(
            Finding(
                finding_id=f"FND-ALERT-{alert.alert_id}",
                incident_id=incident_id,
                title=alert.name,
                summary=(
                    f"Source alert {alert.alert_id} ({alert.severity}) from "
                    f"{alert.source_system or 'source system'}."
                ),
                origin=FindingOrigin.SOURCE_SYSTEM,
                confidence=FindingConfidence.CONFIRMED,
                confidence_reason=(
                    "Preserved source-system alert identity and related event IDs; "
                    "alert_id was not rewritten."
                ),
                citations=citations,
            )
        )

    for entry in timeline:
        event_ids = {
            c.ref_id for c in entry.citations if c.ref_type == CitationRefType.EVENT
        }
        origin = origin_for_event_ids(event_ids, alerts=alerts)
        if origin == FindingOrigin.SOURCE_SYSTEM and event_ids:
            # Timeline narrative plus full alert coverage → both
            origin = FindingOrigin.BOTH
        findings.append(
            Finding(
                finding_id=f"FND-TL-{incident_id}-{entry.order}",
                incident_id=incident_id,
                title=f"{entry.phase.value.replace('_', ' ').title()} activity",
                summary=entry.summary,
                origin=origin,
                confidence=FindingConfidence.LIKELY,
                confidence_reason=(
                    "Deterministic timeline correlation from cited SIEM events "
                    f"with origin={origin.value}."
                ),
                citations=list(entry.citations),
            )
        )

    return findings
