"""Context packer — active incident slice for narrate (no rebuild)."""

from __future__ import annotations

import json
from typing import Any

from sentinel_brief.models import Incident, InvestigationState, SourceAlert


def _allowed_refs(incident: Incident, alerts: list[SourceAlert]) -> set[tuple[str, str]]:
    allowed: set[tuple[str, str]] = set()
    for entry in incident.timeline:
        for cite in entry.citations:
            allowed.add((cite.ref_type.value, cite.ref_id))
    for finding in incident.findings:
        for cite in finding.citations:
            allowed.add((cite.ref_type.value, cite.ref_id))
    for item in incident.blast_radius:
        for cite in item.citations:
            allowed.add((cite.ref_type.value, cite.ref_id))
    for alert in alerts:
        if alert.alert_id in incident.alert_ids or not incident.alert_ids:
            # Include alerts linked to this incident; also allow all alerts when
            # incident has empty alert_ids (investigation-only) if related events overlap.
            allowed.add(("alert", alert.alert_id))
            for eid in alert.related_event_ids:
                allowed.add(("event", eid))
    # Incident-scoped alerts by alert_ids
    for aid in incident.alert_ids:
        allowed.add(("alert", aid))
    return allowed


def pack_active_context(
    state: InvestigationState,
    *,
    incident_id: str,
) -> dict[str, Any]:
    """Build a JSON-serializable context pack for the active incident."""
    incident = next((i for i in state.incidents if i.incident_id == incident_id), None)
    if incident is None:
        raise ValueError(f"Unknown incident_id: {incident_id}")

    scoped_alerts = [
        a
        for a in state.all_alerts
        if a.alert_id in set(incident.alert_ids) or not incident.alert_ids
    ]
    # Prefer alerts explicitly on the incident; if none, keep empty list.
    if incident.alert_ids:
        scoped_alerts = [a for a in state.all_alerts if a.alert_id in set(incident.alert_ids)]
    else:
        scoped_alerts = []

    techniques = []
    seen: set[str] = set()
    for finding in incident.findings:
        for tech in finding.attack_techniques:
            if tech.technique_id in seen:
                continue
            seen.add(tech.technique_id)
            techniques.append(
                {
                    "technique_id": tech.technique_id,
                    "name": tech.name,
                    "evidencing": tech.evidencing.value,
                }
            )

    pack = {
        "investigation_id": state.investigation_id,
        "active_incident_id": incident_id,
        "window": {
            "focus_start": state.window_start.isoformat(),
            "focus_end": state.window_end.isoformat(),
            "query_start": state.query_start.isoformat(),
            "query_end": state.query_end.isoformat(),
            "context_pad_minutes": state.context_pad_minutes,
        },
        "enrichment_notice": state.enrichment_notice,
        "attack_catalogue_version": state.attack_catalogue_version,
        "incident": {
            "incident_id": incident.incident_id,
            "title": incident.title,
            "summary": incident.summary,
            "severity_rank": incident.severity_rank,
            "timeline": [
                {
                    "order": e.order,
                    "phase": e.phase.value,
                    "summary": e.summary,
                    "executive_summary": e.executive_summary,
                    "citations": [
                        {
                            "ref_type": c.ref_type.value,
                            "ref_id": c.ref_id,
                            "timestamp": c.timestamp.isoformat(),
                            "source_type": c.source_type.value if c.source_type else None,
                            "in_context_pad": c.in_context_pad,
                        }
                        for c in e.citations
                    ],
                }
                for e in incident.timeline
            ],
            "findings": [
                {
                    "finding_id": f.finding_id,
                    "title": f.title,
                    "summary": f.summary,
                    "origin": f.origin.value,
                    "confidence": f.confidence.value,
                    "citations": [
                        {"ref_type": c.ref_type.value, "ref_id": c.ref_id}
                        for c in f.citations
                    ],
                    "attack_techniques": [
                        {
                            "technique_id": t.technique_id,
                            "name": t.name,
                            "evidencing": t.evidencing.value,
                        }
                        for t in f.attack_techniques
                    ],
                }
                for f in incident.findings
            ],
            "blast_radius": [
                {
                    "kind": b.kind.value,
                    "value": b.value,
                    "citations": [
                        {"ref_type": c.ref_type.value, "ref_id": c.ref_id}
                        for c in b.citations
                    ],
                }
                for b in incident.blast_radius
            ],
            "gaps": [
                {
                    "gap_id": g.gap_id,
                    "description": g.description,
                    "limits_confidence_for": g.limits_confidence_for,
                    "enrichment_outcome": g.enrichment_outcome.value,
                }
                for g in incident.gaps
            ],
            "alerts": [
                {
                    "alert_id": a.alert_id,
                    "name": a.name,
                    "severity": a.severity,
                    "related_event_ids": a.related_event_ids,
                    "timestamp": a.timestamp.isoformat() if a.timestamp else None,
                }
                for a in scoped_alerts
            ],
            "techniques": techniques,
        },
        "allowed_citations": sorted(
            [
                {"ref_type": rt, "ref_id": rid}
                for rt, rid in _allowed_refs(incident, list(state.all_alerts))
            ],
            key=lambda x: (x["ref_type"], x["ref_id"]),
        ),
    }
    return pack


def pack_context_json(state: InvestigationState, *, incident_id: str) -> str:
    return json.dumps(
        pack_active_context(state, incident_id=incident_id),
        indent=2,
        default=str,
    )
