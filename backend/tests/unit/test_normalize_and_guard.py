"""Canonical aliases, data-component gaps, dossier guard, and chat routing."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from sentinel_brief.agents.intent import infer_panel_focus, route_persona
from sentinel_brief.attack.behaviors import match_behaviors
from sentinel_brief.correlate.build import build_investigation_with_trace
from sentinel_brief.correlate.citations import resolve_citation
from sentinel_brief.correlate.gaps import detect_coverage_gaps
from sentinel_brief.guardrails.dossier import DossierVerifyError, verify_dossier
from sentinel_brief.models import (
    Citation,
    CitationRefType,
    EvidenceEvent,
    Finding,
    FindingConfidence,
    FindingOrigin,
    Incident,
    SourceType,
    TimelineEntry,
    TimelinePhase,
    UserRole,
)
from sentinel_brief.packs import load_pack_by_name


def _event(
    event_id: str,
    event_name: str,
    source_type: SourceType,
    *,
    canonical: dict[str, object] | None = None,
    **fields: object,
) -> EvidenceEvent:
    return EvidenceEvent(
        event_id=event_id,
        source_type=source_type,
        timestamp=datetime(2026, 6, 10, 12, 0, tzinfo=UTC),
        event_name=event_name,
        raw_fields=dict(fields),
        canonical=dict(canonical or {}),
    )


def test_ecs_canonical_fields_match_encoded_powershell() -> None:
    event = _event(
        "EVT-ECS1",
        "process_create",
        SourceType.ENDPOINT,
        canonical={
            "process.parent.name": "cmd.exe",
            "process.name": "powershell.exe",
            "process.command_line": "powershell.exe -enco AAAA",
            "host.name": "WKSTN-99",
            "user.name": "analyst",
        },
    )
    ids = {hit.technique_id for hit in match_behaviors(event)}
    assert "T1059.001" in ids
    assert "T1027" in ids


def test_missing_process_access_flags_data_component_gap() -> None:
    event = _event(
        "EVT-GAP1",
        "process_create",
        SourceType.ENDPOINT,
        process_name="powershell.exe",
        command_line="powershell.exe -enc AAAA",
        hostname="WKSTN-01",
        username="analyst",
    )
    timeline = [
        TimelineEntry(
            incident_id="main",
            order=0,
            phase=TimelinePhase.CREDENTIAL_ACCESS,
            summary="Credential access inferred without process access telemetry.",
            citations=[
                {
                    "ref_type": "event",
                    "ref_id": event.event_id,
                    "source_type": event.source_type,
                    "timestamp": event.timestamp,
                }
            ],
        )
    ]
    gaps = detect_coverage_gaps(
        incident_id="main",
        events=[event],
        timeline=timeline,
        correlated_events=[event],
    )
    gap_ids = {gap.gap_id for gap in gaps}
    assert "GAP-DATA-PROCESS-ACCESS" in gap_ids


def test_dossier_guard_rejects_invented_event_and_technique() -> None:
    pack = load_pack_by_name()
    live_event = pack.events[0]
    citation = {
        "ref_type": "event",
        "ref_id": live_event.event_id,
        "source_type": live_event.source_type,
        "timestamp": live_event.timestamp,
    }
    good = Incident(
        incident_id="main",
        title="Primary intrusion path",
        severity_rank=1,
        timeline=[
            TimelineEntry(
                incident_id="main",
                order=0,
                phase=TimelinePhase.EXECUTION,
                summary="Cited execution.",
                citations=[citation],
            )
        ],
        findings=[
            Finding(
                finding_id="FND-1",
                incident_id="main",
                title="Execution",
                summary="Cited execution.",
                origin=FindingOrigin.INVESTIGATION,
                confidence=FindingConfidence.LIKELY,
                confidence_reason="Deterministic.",
                citations=[citation],
            )
        ],
    )
    verify_dossier(pack=pack, incidents=[good])

    invented_event = good.model_copy(
        update={
            "timeline": [
                TimelineEntry(
                    incident_id="main",
                    order=0,
                    phase=TimelinePhase.EXECUTION,
                    summary="See EVT-9999.",
                    citations=[citation],
                )
            ]
        }
    )
    with pytest.raises(DossierVerifyError, match="EVT-9999"):
        verify_dossier(pack=pack, incidents=[invented_event])

    invented_tech = good.model_copy(
        update={
            "findings": [
                Finding(
                    finding_id="FND-1",
                    incident_id="main",
                    title="Execution",
                    summary="Technique T9999.999 is not in the catalogue.",
                    origin=FindingOrigin.INVESTIGATION,
                    confidence=FindingConfidence.LIKELY,
                    confidence_reason="Deterministic.",
                    citations=[citation],
                )
            ]
        }
    )
    with pytest.raises(DossierVerifyError, match="T9999.999"):
        verify_dossier(pack=pack, incidents=[invented_tech])


def test_investigation_build_emits_split_nodes_and_verified_dossier() -> None:
    result = build_investigation_with_trace(user_id="unit-plan-nodes")
    nodes = [step.get("node") for step in result.workflow_trace]
    assert nodes == [
        "ingest_sanitize",
        "parse_normalize",
        "detect_custom",
        "detect_outliers",
        "detect_sigmahq",
        "correlate",
        "blast_gaps",
        "enrich_attack",
        "synthesize_dossier",
        "verify_dossier",
        "persist",
    ]
    pack = load_pack_by_name()
    event_ids = {event.event_id for event in pack.events}
    for incident in result.state.incidents:
        for entry in incident.timeline:
            for cite in entry.citations:
                assert cite.ref_id in event_ids


def test_persona_routing_prefers_executive_or_drilldown() -> None:
    ciso = route_persona(UserRole.CISO, "Brief me on business impact")
    assert ciso["query_type"] == "executive_summary"
    assert ciso["path"] == "high_level"
    soc = route_persona(UserRole.SOC_ANALYST, "Show me the exact command line")
    assert soc["query_type"] == "technical_drilldown"
    assert soc["path"] == "drill_down"
    contain = route_persona(UserRole.SOC_ANALYST, "What containment steps next?")
    assert contain["query_type"] == "containment_playbook"
    assert contain["path"] == "drill_down"
    assert infer_panel_focus("What was the initial access vector?") == "timeline"
    assert infer_panel_focus("Which MITRE ATT&CK techniques were used?") == "attack"
    assert infer_panel_focus("Where are the gaps in our log coverage?") == "gaps"


def test_resolved_citation_keeps_original_raw_fields() -> None:
    pack = load_pack_by_name()
    event = next(e for e in pack.events if e.event_id == "EVT-0222")
    resolved = resolve_citation(
        Citation(
            ref_type=CitationRefType.EVENT,
            ref_id=event.event_id,
            source_type=event.source_type,
            timestamp=event.timestamp,
        ),
        pack=pack,
    )
    assert resolved.event is not None
    assert "command_line" in resolved.event.raw_fields
    assert resolved.event.canonical.get("process.command_line")
