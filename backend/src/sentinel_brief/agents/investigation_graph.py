"""
Investigation LangGraph: ingest → correlate → ATT&CK → SIEM enrich → persist.

Deterministic tools at each node (not LLM-invented timelines). Traced for demo.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph
from langsmith import traceable

from sentinel_brief.agents.workflow_trace import step
from sentinel_brief.attack.catalogue import get_attack_catalogue
from sentinel_brief.attack.map_findings import map_techniques_onto_findings
from sentinel_brief.correlate.blast_radius import extract_blast_radius
from sentinel_brief.correlate.enrich import compose_enrichment_notice, enrich_gaps_for_slice
from sentinel_brief.correlate.gaps import detect_coverage_gaps
from sentinel_brief.correlate.incidents import (
    IncidentSlice,
    pick_default_incident_id,
    split_incident_slices,
)
from sentinel_brief.correlate.origins import build_findings_for_incident, preserve_alerts
from sentinel_brief.correlate.timeline import build_timeline
from sentinel_brief.ingest.loader import EvidencePack, load_default_pack
from sentinel_brief.ingest.window import WindowedEvidence, apply_window
from sentinel_brief.models import EvidenceEvent, Incident, InvestigationState, SourceAlert
from sentinel_brief.observability.langsmith import investigation_trace_context
from sentinel_brief.observability.metrics import timed_section
from sentinel_brief.storage.factory import get_investigation_repository


class InvestigationGraphState(TypedDict, total=False):
    user_id: str
    window_start: datetime | None
    window_end: datetime | None
    context_pad_minutes: int | None
    pack: EvidencePack
    windowed: WindowedEvidence
    all_alerts: list[SourceAlert]
    slices: list[IncidentSlice]
    catalogue_version: str
    # Mid-pipeline: list of dicts with slice meta + events/alerts/timeline/findings/blast/gaps
    draft_incidents: list[dict[str, Any]]
    enrichment_ids: list[str]
    notice_fragments: list[str]
    incidents: list[Incident]
    state: InvestigationState
    workflow_trace: list[dict[str, Any]]
    error: str | None


def _cache_key(user_id: str) -> str:
    return f"user:{user_id}:investigation"


def _composite_evidence_hash(
    pack_hash: str,
    *,
    window_start: datetime,
    window_end: datetime,
    context_pad_minutes: int,
    query_start: datetime,
    query_end: datetime,
    enrichment_event_ids: list[str] | None = None,
) -> str:
    payload = {
        "pack": pack_hash,
        "window_start": window_start.isoformat(),
        "window_end": window_end.isoformat(),
        "context_pad_minutes": context_pad_minutes,
        "query_start": query_start.isoformat(),
        "query_end": query_end.isoformat(),
        "enrichment_event_ids": sorted(enrichment_event_ids or []),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def state_to_api_dict(state: InvestigationState) -> dict[str, Any]:
    data = state.model_dump(mode="json")
    data["alerts"] = data.pop("all_alerts", [])
    return data


@traceable(name="tool_load_evidence_pack", run_type="tool")
def _tool_load_pack() -> EvidencePack:
    return load_default_pack()


@traceable(name="tool_apply_window", run_type="tool")
def _tool_apply_window(
    pack: EvidencePack,
    *,
    window_start: datetime | None,
    window_end: datetime | None,
    context_pad_minutes: int | None,
) -> WindowedEvidence:
    return apply_window(
        pack,
        window_start=window_start,
        window_end=window_end,
        context_pad_minutes=context_pad_minutes,
    )


@traceable(name="tool_split_incidents", run_type="tool")
def _tool_split(events: list[EvidenceEvent], alerts: list[SourceAlert]) -> list[IncidentSlice]:
    return split_incident_slices(events, alerts)


@traceable(name="tool_build_timeline", run_type="tool")
def _tool_timeline(*, incident_id: str, events: list[EvidenceEvent], alerts: list[SourceAlert]):
    return build_timeline(incident_id=incident_id, events=events, alerts=alerts)


@traceable(name="tool_map_attack", run_type="tool")
def _tool_map_attack(findings: list[Any], events: list[EvidenceEvent], catalogue: Any):
    return map_techniques_onto_findings(findings, events, catalogue=catalogue)


def _node_ingest_parse(state: InvestigationGraphState) -> InvestigationGraphState:
    trace = list(state.get("workflow_trace") or [])
    pack = _tool_load_pack()
    if pack.collection_window_start is None or pack.collection_window_end is None:
        return {"error": "Evidence pack missing collection window metadata"}
    windowed = _tool_apply_window(
        pack,
        window_start=state.get("window_start"),
        window_end=state.get("window_end"),
        context_pad_minutes=state.get("context_pad_minutes"),
    )
    all_alerts = preserve_alerts(windowed.alerts)
    trace.append(
        step(
            "ingest_parse",
            tools=["tool_load_evidence_pack", "tool_apply_window"],
            detail="Load SIEM pack, strip notes, apply focus window + context pad",
            counts={
                "events": len(windowed.events),
                "alerts": len(all_alerts),
            },
        )
    )
    return {
        "pack": pack,
        "windowed": windowed,
        "all_alerts": list(all_alerts),
        "workflow_trace": trace,
        "error": None,
    }


def _node_correlate(state: InvestigationGraphState) -> InvestigationGraphState:
    if state.get("error"):
        return {}
    trace = list(state.get("workflow_trace") or [])
    windowed = state["windowed"]
    all_alerts = state["all_alerts"]
    slices = _tool_split(windowed.events, all_alerts)
    catalogue = get_attack_catalogue()

    drafts: list[dict[str, Any]] = []
    for sl in slices:
        timeline = _tool_timeline(
            incident_id=sl.incident_id,
            events=list(sl.events),
            alerts=list(sl.alerts),
        )
        findings = build_findings_for_incident(
            incident_id=sl.incident_id,
            events=list(sl.events),
            alerts=list(sl.alerts),
            timeline=timeline,
        )
        blast = extract_blast_radius(incident_id=sl.incident_id, events=list(sl.events))
        gaps = detect_coverage_gaps(
            incident_id=sl.incident_id,
            events=list(sl.events),
            timeline=timeline,
        )
        drafts.append(
            {
                "slice": sl,
                "events": list(sl.events),
                "alerts": list(sl.alerts),
                "timeline": timeline,
                "findings": findings,
                "blast": blast,
                "gaps": gaps,
            }
        )

    trace.append(
        step(
            "correlate",
            tools=["tool_split_incidents", "tool_build_timeline"],
            detail="Split incidents; build timelines, findings, blast radius, gaps",
            counts={
                "incidents": len(drafts),
                "timeline_entries": sum(len(d["timeline"]) for d in drafts),
            },
        )
    )
    return {
        "slices": slices,
        "catalogue_version": catalogue.version,
        "draft_incidents": drafts,
        "workflow_trace": trace,
    }


def _node_enrich_attack(state: InvestigationGraphState) -> InvestigationGraphState:
    if state.get("error"):
        return {}
    trace = list(state.get("workflow_trace") or [])
    catalogue = get_attack_catalogue()
    drafts = list(state.get("draft_incidents") or [])
    tech_count = 0
    for draft in drafts:
        findings = _tool_map_attack(draft["findings"], draft["events"], catalogue)
        draft["findings"] = findings
        for f in findings:
            tech_count += len(f.attack_techniques or [])
    trace.append(
        step(
            "enrich_attack",
            tools=["tool_map_attack"],
            detail="Map findings to local ATT&CK catalogue",
            counts={"technique_links": tech_count, "incidents": len(drafts)},
        )
    )
    return {"draft_incidents": drafts, "workflow_trace": trace, "catalogue_version": catalogue.version}


def _node_enrich_siem(state: InvestigationGraphState) -> InvestigationGraphState:
    if state.get("error"):
        return {}
    trace = list(state.get("workflow_trace") or [])
    windowed = state["windowed"]
    bounds = windowed.bounds
    user_id = state["user_id"]
    drafts = list(state.get("draft_incidents") or [])
    catalogue = get_attack_catalogue()
    notice_fragments: list[str] = []
    enrichment_ids: list[str] = []

    for draft in drafts:
        sl: IncidentSlice = draft["slice"]
        updated_gaps, enrich_events, fragments = enrich_gaps_for_slice(
            gaps=list(draft["gaps"] or []),
            events=draft["events"],
            incident_id=sl.incident_id,
            time_start=bounds.query_start,
            time_end=bounds.query_end,
            user_id=user_id,
        )
        notice_fragments.extend(fragments)
        enrichment_ids.extend(e.event_id for e in enrich_events)
        merged = list(draft["events"]) + list(enrich_events)
        # Re-correlate surfaces after enrichment fill (keep gap outcomes)
        timeline = _tool_timeline(
            incident_id=sl.incident_id,
            events=merged,
            alerts=draft["alerts"],
        )
        findings = build_findings_for_incident(
            incident_id=sl.incident_id,
            events=merged,
            alerts=draft["alerts"],
            timeline=timeline,
        )
        findings = _tool_map_attack(findings, merged, catalogue)
        blast = extract_blast_radius(incident_id=sl.incident_id, events=merged)
        draft.update(
            {
                "events": merged,
                "timeline": timeline,
                "findings": findings,
                "blast": blast,
                "gaps": updated_gaps,
            }
        )

    trace.append(
        step(
            "enrich_siem",
            tools=["query_siem_enrichment"],
            detail="Auto-enrich coverage gaps via MCP mock SIEM",
            counts={
                "enrichment_events": len(enrichment_ids),
                "notice_parts": len(notice_fragments),
            },
        )
    )
    return {
        "draft_incidents": drafts,
        "enrichment_ids": enrichment_ids,
        "notice_fragments": notice_fragments,
        "workflow_trace": trace,
    }


def _node_persist(state: InvestigationGraphState) -> InvestigationGraphState:
    if state.get("error"):
        return {}
    trace = list(state.get("workflow_trace") or [])
    pack = state["pack"]
    windowed = state["windowed"]
    bounds = windowed.bounds
    drafts = state.get("draft_incidents") or []
    slices = state.get("slices") or []
    enrichment_ids = list(state.get("enrichment_ids") or [])
    notice_fragments = list(state.get("notice_fragments") or [])

    incidents: list[Incident] = []
    for draft in drafts:
        sl: IncidentSlice = draft["slice"]
        timeline = draft["timeline"]
        findings = draft["findings"]
        blast = draft["blast"]
        gaps = draft["gaps"]
        incidents.append(
            Incident(
                incident_id=sl.incident_id,
                title=sl.title,
                severity_rank=sl.severity_rank,
                is_default_candidate=sl.is_default_candidate,
                summary=(
                    f"{len(timeline)} phase(s), {len(findings)} finding(s), "
                    f"{len(blast)} blast item(s), {len(gaps)} gap(s)."
                    if draft["events"] or draft["alerts"] or timeline
                    else "No events in the selected query window."
                ),
                timeline=timeline,
                findings=findings,
                finding_ids=[f.finding_id for f in findings],
                alert_ids=[a.alert_id for a in draft["alerts"]],
                blast_radius=blast,
                gaps=gaps,
            )
        )

    if not windowed.events and not windowed.alerts:
        incidents = []

    evidence_hash = _composite_evidence_hash(
        pack.evidence_hash,
        window_start=bounds.window_start,
        window_end=bounds.window_end,
        context_pad_minutes=bounds.context_pad_minutes,
        query_start=bounds.query_start,
        query_end=bounds.query_end,
        enrichment_event_ids=enrichment_ids,
    )
    active_id = pick_default_incident_id(slices) if incidents else None
    if incidents and active_id is None:
        active_id = max(incidents, key=lambda i: i.severity_rank).incident_id

    inv_state = InvestigationState(
        investigation_id=str(uuid.uuid4()),
        window_start=bounds.window_start,
        window_end=bounds.window_end,
        context_pad_minutes=bounds.context_pad_minutes,
        query_start=bounds.query_start,
        query_end=bounds.query_end,
        evidence_hash=evidence_hash,
        built_at=datetime.now(UTC),
        incidents=incidents,
        active_incident_id=active_id,
        all_alerts=list(state["all_alerts"]),
        enrichment_notice=compose_enrichment_notice(notice_fragments),
        attack_catalogue_version=state.get("catalogue_version")
        or get_attack_catalogue().version,
    )

    trace.append(
        step(
            "persist",
            tools=["investigation_cache"],
            detail="Assemble InvestigationState IR and cache",
            counts={"incidents": len(incidents)},
        )
    )

    user_id = state["user_id"]
    payload = state_to_api_dict(inv_state)
    payload["workflow_trace"] = trace
    repo = get_investigation_repository()
    repo.put(_cache_key(user_id), payload, ttl_seconds=60 * 60 * 8)

    return {
        "incidents": incidents,
        "state": inv_state,
        "workflow_trace": trace,
    }


def build_investigation_graph():
    graph = StateGraph(InvestigationGraphState)
    graph.add_node("ingest_parse", _node_ingest_parse)
    graph.add_node("correlate", _node_correlate)
    graph.add_node("enrich_attack", _node_enrich_attack)
    graph.add_node("enrich_siem", _node_enrich_siem)
    graph.add_node("persist", _node_persist)
    graph.set_entry_point("ingest_parse")
    graph.add_edge("ingest_parse", "correlate")
    graph.add_edge("correlate", "enrich_attack")
    graph.add_edge("enrich_attack", "enrich_siem")
    graph.add_edge("enrich_siem", "persist")
    graph.add_edge("persist", END)
    return graph.compile()


_INV_GRAPH = None


def get_investigation_graph():
    global _INV_GRAPH
    if _INV_GRAPH is None:
        _INV_GRAPH = build_investigation_graph()
    return _INV_GRAPH


@dataclass
class InvestigationBuildResult:
    state: InvestigationState
    workflow_trace: list[dict[str, Any]] = field(default_factory=list)


def run_investigation_graph(
    *,
    user_id: str,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
    context_pad_minutes: int | None = None,
) -> InvestigationBuildResult:
    """Execute the multi-step investigation agent workflow."""
    if not user_id or not str(user_id).strip():
        raise ValueError("user_id is required")

    with timed_section("build_investigation"):
        with investigation_trace_context(
            user_id=user_id,
            tags=["investigation", "build"],
            extra={"workflow": "investigation_graph"},
        ):
            result = get_investigation_graph().invoke(
                {
                    "user_id": user_id,
                    "window_start": window_start,
                    "window_end": window_end,
                    "context_pad_minutes": context_pad_minutes,
                    "workflow_trace": [],
                }
            )

    if result.get("error"):
        raise ValueError(str(result["error"]))
    state = result.get("state")
    if state is None:
        raise ValueError("Investigation graph did not produce state")
    return InvestigationBuildResult(
        state=state,
        workflow_trace=list(result.get("workflow_trace") or []),
    )
