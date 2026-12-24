"""
Investigation LangGraph:
ingest → parse → [SigmaHQ | custom Sigma | PyOD outliers] → correlate → blast/gaps
→ ATT&CK → synthesize → verify → persist.

The three detectors are independent branches of one graph step. They run on
Python threads, so the gain is separation, not speed.
"""

from __future__ import annotations

import operator
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, TypedDict

from langgraph.graph import END, StateGraph
from langsmith import traceable

from sentinel_brief.agents.investigation_llm import synthesize_dossier_narratives
from sentinel_brief.agents.overview import build_overview, plain_summary
from sentinel_brief.agents.workflow_trace import step
from sentinel_brief.attack.catalogue import get_attack_catalogue
from sentinel_brief.attack.data_components import detect_technique_data_gaps
from sentinel_brief.attack.map_findings import map_techniques_onto_findings
from sentinel_brief.correlate.blast_radius import extract_blast_radius
from sentinel_brief.correlate.chain import correlate_chain
from sentinel_brief.correlate.dossier_store import persist_investigation_dossier
from sentinel_brief.correlate.entities import parse_networks
from sentinel_brief.correlate.exfiltration import assess_exfiltration
from sentinel_brief.correlate.gaps import detect_coverage_gaps
from sentinel_brief.correlate.origins import build_findings_for_incident
from sentinel_brief.correlate.timeline import build_timeline
from sentinel_brief.detect.hits import BehaviorHit, merge_hits
from sentinel_brief.detect.outliers import OutlierLead, detect_outliers
from sentinel_brief.detect.packs import custom_pack, run_custom, run_sigmahq, sigmahq_pack
from sentinel_brief.detect.records import build_detections
from sentinel_brief.guardrails.dossier import DossierVerifyError, verify_dossier
from sentinel_brief.ingest import EvidencePack, display_range, normalize_pack
from sentinel_brief.models import (
    Detection,
    EvidenceEvent,
    ExfiltrationAssessment,
    Incident,
    InvestigationState,
)
from sentinel_brief.observability.langsmith import investigation_trace_context
from sentinel_brief.observability.metrics import timed_section
from sentinel_brief.packs import (
    current_pack_name,
    load_sanitized_pack_by_name,
    use_pack,
)
from sentinel_brief.storage import get_investigation_repository

PACK_INCIDENT_ID = "main"
PACK_INCIDENT_TITLE = "Primary intrusion path"
CORRELATE_VERSION = "7"
MAX_DOSSIER_RETRIES = 2


class InvestigationGraphState(TypedDict, total=False):
    user_id: str
    pack: EvidencePack
    catalogue_version: str
    events: list[EvidenceEvent]
    sigmahq_hits: dict[str, list[BehaviorHit]]
    custom_hits: dict[str, list[BehaviorHit]]
    outliers: list[OutlierLead]
    hits: dict[str, list[BehaviorHit]]
    detections: list[Detection]
    exfiltration: ExfiltrationAssessment
    correlated_events: list[EvidenceEvent]
    timeline: list[Any]
    findings: list[Any]
    blast: list[Any]
    gaps: list[Any]
    incident_summary: str
    deterministic_timeline: list[Any]
    deterministic_findings: list[Any]
    deterministic_summary: str
    dossier_retries: int
    verify_feedback: str | None
    state: InvestigationState
    # Three detectors write in the same step, so the trace needs a reducer.
    workflow_trace: Annotated[list[dict[str, Any]], operator.add]
    error: str | None


def _cache_key(user_id: str, pack_name: str | None = None) -> str:
    return (
        f"user:{user_id}:investigation:{pack_name or current_pack_name()}"
        f":corr:{CORRELATE_VERSION}"
    )


def state_to_api_dict(state: InvestigationState) -> dict[str, Any]:
    return state.model_dump(mode="json")


@traceable(name="tool_load_sanitized_pack", run_type="tool")
def _tool_load_pack() -> EvidencePack:
    return load_sanitized_pack_by_name()


@traceable(name="tool_build_timeline", run_type="tool")
def _tool_timeline(
    *,
    incident_id: str,
    events: list[EvidenceEvent],
    metadata: dict[str, Any] | None = None,
    hits: dict[str, list[BehaviorHit]] | None = None,
    exfiltration: ExfiltrationAssessment | None = None,
):
    return build_timeline(
        incident_id=incident_id,
        events=events,
        metadata=metadata,
        hits=hits,
        exfiltration=exfiltration.status if exfiltration else None,
    )


@traceable(name="tool_map_attack", run_type="tool")
def _tool_map_attack(
    findings: list[Any],
    events: list[EvidenceEvent],
    catalogue: Any,
    metadata: dict[str, Any] | None = None,
    hits: dict[str, list[BehaviorHit]] | None = None,
):
    return map_techniques_onto_findings(
        findings,
        events,
        catalogue=catalogue,
        metadata=metadata,
        hits=hits,
    )


def _node_ingest_sanitize(state: InvestigationGraphState) -> InvestigationGraphState:
    trace: list[dict[str, Any]] = []
    pack = _tool_load_pack()
    events = list(pack.events)
    trace.append(
        step(
            "ingest_sanitize",
            tools=["tool_load_sanitized_pack"],
            detail="Load SIEM pack, strip notes, hash evidence, keep every event",
            counts={"events": len(events)},
        )
    )
    return {
        "pack": pack,
        "events": events,
        "workflow_trace": trace,
        "error": None,
        "dossier_retries": 0,
    }


def _node_parse_normalize(state: InvestigationGraphState) -> InvestigationGraphState:
    if state.get("error"):
        return {}
    trace: list[dict[str, Any]] = []
    pack = state.get("pack")
    if pack is None:
        return {"error": "Evidence pack missing before parse/normalize"}
    normalized = normalize_pack(pack)
    events = list(normalized.events)
    canonical_fields = sum(len(event.canonical) for event in events)
    trace.append(
        step(
            "parse_normalize",
            tools=["tool_canonicalize_events"],
            detail="Map source fields onto CanonicalEvent and sort chronologically in UTC",
            counts={"events": len(events), "canonical_fields": canonical_fields},
        )
    )
    return {
        "pack": normalized,
        "events": events,
        "workflow_trace": trace,
        "error": None,
    }


def _pack_networks(state: InvestigationGraphState) -> list[Any]:
    metadata = dict(getattr(state.get("pack"), "metadata", {}) or {})
    return parse_networks(metadata.get("known_internal_subnets"))


def _node_detect_sigmahq(state: InvestigationGraphState) -> InvestigationGraphState:
    if state.get("error"):
        return {}
    hits = run_sigmahq(list(state.get("events") or []), _pack_networks(state))
    return {
        "sigmahq_hits": hits,
        "workflow_trace": [
            step(
                "detect_sigmahq",
                tools=["pysigma"],
                detail="Run the vendored SigmaHQ rules unchanged",
                counts={"rules": len(sigmahq_pack().rules), "events_hit": len(hits)},
            )
        ],
    }


def _node_detect_custom(state: InvestigationGraphState) -> InvestigationGraphState:
    if state.get("error"):
        return {}
    hits = run_custom(list(state.get("events") or []), _pack_networks(state))
    pack = custom_pack()
    return {
        "custom_hits": hits,
        "workflow_trace": [
            step(
                "detect_custom",
                tools=["pysigma"],
                detail="Run custom Sigma rules, including multi-event correlation rules",
                counts={
                    "rules": len(pack.rules) + len(pack.correlations),
                    "events_hit": len(hits),
                },
            )
        ],
    }


def _node_detect_outliers(state: InvestigationGraphState) -> InvestigationGraphState:
    if state.get("error"):
        return {}
    leads = detect_outliers(list(state.get("events") or []))
    return {
        "outliers": leads,
        "workflow_trace": [
            step(
                "detect_outliers",
                tools=["pyod_iforest"],
                detail="Rank statistically unusual events as leads, not findings",
                counts={"leads": len(leads)},
            )
        ],
    }


def _node_correlate(state: InvestigationGraphState) -> InvestigationGraphState:
    if state.get("error"):
        return {}
    trace: list[dict[str, Any]] = []
    events = list(state.get("events") or [])
    pack = state.get("pack")
    metadata = dict(getattr(pack, "metadata", {}) or {})
    catalogue = get_attack_catalogue()
    # Custom rules rank first because each one pins a single tactic.
    hits = merge_hits(state.get("custom_hits") or {}, state.get("sigmahq_hits") or {})
    chain = correlate_chain(events, metadata=metadata, hits=hits)
    correlated = list(chain.events)
    detections = build_detections(
        hits=hits,
        outliers=list(state.get("outliers") or []),
        chain_ids={event.event_id for event in correlated},
    )
    corroborated = sum(1 for item in detections if item.outlier_status == "corroborated")
    trace.append(
        step(
            "correlate",
            tools=["tool_detect_seeds", "tool_networkx_entity_graph"],
            detail="Seed from rule hits, expand the NetworkX actor/host/IP graph, check outliers",
            counts={
                "seed_events": len(chain.seed_ids),
                "correlated_events": len(correlated),
                "outliers_corroborated": corroborated,
            },
        )
    )
    return {
        "catalogue_version": catalogue.version,
        "correlated_events": correlated,
        "hits": hits,
        "detections": detections,
        "workflow_trace": trace,
    }


def _node_blast_gaps(state: InvestigationGraphState) -> InvestigationGraphState:
    if state.get("error"):
        return {}
    trace: list[dict[str, Any]] = []
    events = list(state.get("events") or [])
    correlated = list(state.get("correlated_events") or [])
    pack = state.get("pack")
    metadata = dict(getattr(pack, "metadata", {}) or {})
    hits = state.get("hits") or {}
    exfiltration = assess_exfiltration(
        chain=correlated,
        events=events,
        networks=_pack_networks(state),
        hits=hits,
    )
    timeline = _tool_timeline(
        incident_id=PACK_INCIDENT_ID,
        events=correlated,
        metadata=metadata,
        hits=hits,
        exfiltration=exfiltration,
    )
    blast = extract_blast_radius(
        incident_id=PACK_INCIDENT_ID,
        events=correlated,
        metadata=metadata,
    )
    gaps = detect_coverage_gaps(
        incident_id=PACK_INCIDENT_ID,
        events=events,
        timeline=timeline,
        correlated_events=correlated,
        metadata=metadata,
    )
    trace.append(
        step(
            "blast_gaps",
            tools=["tool_networkx_components", "tool_data_components"],
            detail=(
                "Traverse the entity graph, check MITRE data-component coverage; "
                f"exfiltration {exfiltration.status.value}"
            ),
            counts={
                "timeline_entries": len(timeline),
                "blast_items": len(blast),
                "gaps": len(gaps),
            },
        )
    )
    return {
        "timeline": timeline,
        "blast": blast,
        "gaps": gaps,
        "exfiltration": exfiltration,
        "workflow_trace": trace,
    }


def _node_enrich_attack(state: InvestigationGraphState) -> InvestigationGraphState:
    if state.get("error"):
        return {}
    trace: list[dict[str, Any]] = []
    catalogue = get_attack_catalogue()
    events = list(state.get("events") or [])
    pack = state.get("pack")
    metadata = dict(getattr(pack, "metadata", {}) or {})
    findings = build_findings_for_incident(
        incident_id=PACK_INCIDENT_ID,
        timeline=list(state.get("timeline") or []),
    )
    findings = _tool_map_attack(findings, events, catalogue, metadata, state.get("hits") or {})
    gaps = list(state.get("gaps") or [])
    existing_gap_ids = {gap.gap_id for gap in gaps}
    for gap in detect_technique_data_gaps(events=events, findings=findings):
        if gap.gap_id not in existing_gap_ids:
            gaps.append(gap)
            existing_gap_ids.add(gap.gap_id)
    tech_count = sum(len(f.attack_techniques or []) for f in findings)
    timeline = list(state.get("timeline") or [])
    blast = list(state.get("blast") or [])
    draft = Incident(
        incident_id=PACK_INCIDENT_ID,
        title=PACK_INCIDENT_TITLE,
        severity_rank=100,
        timeline=timeline,
        findings=findings,
        blast_radius=blast,
        gaps=gaps,
        exfiltration=state.get("exfiltration"),
    )
    summary = plain_summary(draft, {event.event_id: event for event in events})
    trace.append(
        step(
            "enrich_attack",
            tools=["tool_map_attack", "attack_index"],
            detail="Attach techniques from rule hits, named from the local ATT&CK index",
            counts={"technique_links": tech_count, "incidents": 1 if events else 0},
        )
    )
    return {
        "findings": findings,
        "gaps": gaps,
        "incident_summary": summary,
        "deterministic_timeline": timeline,
        "deterministic_findings": findings,
        "deterministic_summary": summary,
        "workflow_trace": trace,
        "catalogue_version": catalogue.version,
    }


def _node_synthesize_dossier(state: InvestigationGraphState) -> InvestigationGraphState:
    if state.get("error"):
        return {}
    trace: list[dict[str, Any]] = []
    timeline, findings, summary = synthesize_dossier_narratives(
        timeline=list(state.get("timeline") or []),
        findings=list(state.get("findings") or []),
        incident_summary=str(state.get("incident_summary") or ""),
        gaps=list(state.get("gaps") or []),
        exfiltration=state.get("exfiltration"),
        feedback=state.get("verify_feedback"),
    )
    retries = int(state.get("dossier_retries") or 0)
    trace.append(
        step(
            "synthesize_dossier",
            tools=["dossier_structured_output"],
            detail=(
                "Retry dossier narrative after verifier feedback"
                if state.get("verify_feedback")
                else "Compile cited timeline, blast radius, and gaps"
            ),
            counts={"retry": retries},
        )
    )
    return {
        "timeline": timeline,
        "findings": findings,
        "incident_summary": summary,
        "verify_feedback": None,
        "workflow_trace": trace,
    }


def _assemble_incidents(state: InvestigationGraphState) -> list[Incident]:
    events = list(state.get("events") or [])
    if not events:
        return []
    timeline = list(state.get("timeline") or [])
    findings = list(state.get("findings") or [])
    blast = list(state.get("blast") or [])
    gaps = list(state.get("gaps") or [])
    incident = Incident(
        incident_id=PACK_INCIDENT_ID,
        title=PACK_INCIDENT_TITLE,
        severity_rank=100,
        is_default_candidate=True,
        summary=str(state.get("incident_summary") or "") or "No events in this investigation.",
        timeline=timeline,
        findings=findings,
        finding_ids=[finding.finding_id for finding in findings],
        blast_radius=blast,
        gaps=gaps,
        exfiltration=state.get("exfiltration"),
    )
    overview = build_overview(incident, events, list(state.get("detections") or []))
    return [incident.model_copy(update={"overview": overview})]


def _node_verify_dossier(state: InvestigationGraphState) -> InvestigationGraphState:
    if state.get("error"):
        return {}
    trace: list[dict[str, Any]] = []
    pack = state.get("pack")
    if pack is None:
        return {"error": "Evidence pack missing before dossier verification"}
    incidents = _assemble_incidents(state)
    retries = int(state.get("dossier_retries") or 0)
    try:
        verify_dossier(
            pack=pack,
            incidents=incidents,
            catalogue=get_attack_catalogue(),
        )
    except DossierVerifyError as exc:
        if retries < MAX_DOSSIER_RETRIES:
            next_retry = retries + 1
            trace.append(
                step(
                    "verify_dossier",
                    tools=["verify_dossier"],
                    detail=f"RETRY ({next_retry}/{MAX_DOSSIER_RETRIES}): {exc}",
                )
            )
            return {
                "dossier_retries": next_retry,
                "verify_feedback": str(exc),
                "timeline": list(state.get("deterministic_timeline") or []),
                "findings": list(state.get("deterministic_findings") or []),
                "incident_summary": str(state.get("deterministic_summary") or ""),
                "workflow_trace": trace,
            }
        trace.append(
            step(
                "verify_dossier",
                tools=["verify_dossier"],
                detail=f"FALLBACK after retries: {exc}",
            )
        )
        return {
            "timeline": list(state.get("deterministic_timeline") or []),
            "findings": list(state.get("deterministic_findings") or []),
            "incident_summary": str(state.get("deterministic_summary") or ""),
            "verify_feedback": None,
            "workflow_trace": trace,
        }

    trace.append(
        step(
            "verify_dossier",
            tools=["verify_dossier"],
            detail="EVT-XXXX and TXXXX IDs verified; unconfirmed exfil claims blocked",
            counts={"incidents": len(incidents)},
        )
    )
    return {"verify_feedback": None, "workflow_trace": trace}


def _route_after_verify(
    state: InvestigationGraphState,
) -> Literal["synthesize_dossier", "persist"]:
    return "synthesize_dossier" if state.get("verify_feedback") else "persist"


def _node_persist(state: InvestigationGraphState) -> InvestigationGraphState:
    if state.get("error"):
        return {}
    trace: list[dict[str, Any]] = []
    pack = state["pack"]
    incidents = _assemble_incidents(state)
    display_start, display_end = display_range(pack)
    inv_state = InvestigationState(
        investigation_id=str(uuid.uuid4()),
        window_start=display_start,
        window_end=display_end,
        evidence_hash=pack.evidence_hash,
        built_at=datetime.now(UTC),
        incidents=incidents,
        active_incident_id=PACK_INCIDENT_ID if incidents else None,
        detections=list(state.get("detections") or []),
        attack_catalogue_version=state.get("catalogue_version")
        or get_attack_catalogue().version,
        pack_sha256=pack.file_sha256,
        pack_name=pack.path.name,
    )
    verify_dossier(
        pack=pack,
        incidents=incidents,
        catalogue=get_attack_catalogue(),
    )
    trace.append(
        step(
            "persist",
            tools=["investigation_dossier", "investigation_cache"],
            detail="Persist investigation_dossier.json, CanonicalEvent index, and cache",
            counts={"incidents": len(incidents)},
        )
    )
    full_trace = [*(state.get("workflow_trace") or []), *trace]
    persist_investigation_dossier(
        state=inv_state,
        pack=pack,
        workflow_trace=full_trace,
    )
    user_id = state["user_id"]
    payload = state_to_api_dict(inv_state)
    payload["workflow_trace"] = full_trace
    repo = get_investigation_repository()
    repo.put(_cache_key(user_id, pack.path.name), payload, ttl_seconds=60 * 60 * 8)
    return {"state": inv_state, "workflow_trace": trace}


def build_investigation_graph():
    graph = StateGraph(InvestigationGraphState)
    graph.add_node("ingest_sanitize", _node_ingest_sanitize)
    graph.add_node("parse_normalize", _node_parse_normalize)
    graph.add_node("detect_sigmahq", _node_detect_sigmahq)
    graph.add_node("detect_custom", _node_detect_custom)
    graph.add_node("detect_outliers", _node_detect_outliers)
    graph.add_node("correlate", _node_correlate)
    graph.add_node("blast_gaps", _node_blast_gaps)
    graph.add_node("enrich_attack", _node_enrich_attack)
    graph.add_node("synthesize_dossier", _node_synthesize_dossier)
    graph.add_node("verify_dossier", _node_verify_dossier)
    graph.add_node("persist", _node_persist)
    graph.set_entry_point("ingest_sanitize")
    graph.add_edge("ingest_sanitize", "parse_normalize")
    detectors = ["detect_sigmahq", "detect_custom", "detect_outliers"]
    for detector in detectors:
        graph.add_edge("parse_normalize", detector)
    # A list source makes correlate wait for all three.
    graph.add_edge(detectors, "correlate")
    graph.add_edge("correlate", "blast_gaps")
    graph.add_edge("blast_gaps", "enrich_attack")
    graph.add_edge("enrich_attack", "synthesize_dossier")
    graph.add_edge("synthesize_dossier", "verify_dossier")
    graph.add_conditional_edges(
        "verify_dossier",
        _route_after_verify,
        {"synthesize_dossier": "synthesize_dossier", "persist": "persist"},
    )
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
    pack_name: str | None = None,
) -> InvestigationBuildResult:
    """Execute the multi-step investigation agent workflow over every pack event."""
    if not user_id or not str(user_id).strip():
        raise ValueError("user_id is required")

    with (
        use_pack(pack_name),
        timed_section("build_investigation"),
        investigation_trace_context(
            user_id=user_id,
            tags=["investigation", "build"],
            extra={"workflow": "investigation_graph", "pack_name": current_pack_name()},
        ),
    ):
        result = get_investigation_graph().invoke(
            {
                "user_id": user_id,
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
