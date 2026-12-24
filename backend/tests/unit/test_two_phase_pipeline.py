"""Unit tests for the two-phase investigation pipeline."""

from __future__ import annotations

import json

from langchain_core.messages import AIMessage

from sentinel_brief.agents import graph as chat_graph
from sentinel_brief.agents import investigation_llm
from sentinel_brief.attack.map_findings import map_techniques_onto_findings
from sentinel_brief.attack.sigma_engine import match_sigma_rules
from sentinel_brief.attack.stix_lookup import lookup_stix_technique
from sentinel_brief.config import get_settings
from sentinel_brief.correlate.build import build_investigation
from sentinel_brief.correlate.chain import correlate_chain
from sentinel_brief.correlate.dossier_store import load_persisted_dossier
from sentinel_brief.correlate.graph import build_entity_graph, graph_slice
from sentinel_brief.correlate.origins import build_findings_for_incident
from sentinel_brief.correlate.timeline import build_timeline
from sentinel_brief.models import UserRole
from sentinel_brief.packs import load_pack_by_name


def test_networkx_chain_keeps_live_pack_scope() -> None:
    pack = load_pack_by_name()
    chain = correlate_chain(pack.events, metadata=pack.metadata)
    assert len(pack.events) == 242
    assert len(chain.seed_ids) == 17
    assert len(chain.events) == 22
    assert {user for event in chain.events for user in (event.canonical.get("user.name"),)} - {
        None
    } <= {"jdavis"}
    graph = build_entity_graph(pack.events, metadata=pack.metadata)
    sliced = graph_slice(graph, event_id=chain.events[0].event_id, hops=1)
    assert sliced["events"]
    assert sliced["nodes"]


def test_sigma_and_stix_lookup_are_local() -> None:
    pack = load_pack_by_name()
    event = next(item for item in pack.events if item.event_id == "EVT-0222")
    assert any(hit.technique_id == "T1059.001" for hit in match_sigma_rules(event))
    looked = lookup_stix_technique("T1059.001")
    assert looked is not None
    assert looked["name"]
    assert lookup_stix_technique("T9999.999") is None


def test_persist_writes_dossier_and_canonical_index() -> None:
    build_investigation(user_id="unit-dossier-persist")
    payload = load_persisted_dossier()
    assert payload is not None
    assert payload["canonical_events"]
    assert len(payload["canonical_events"]) == 242
    path = get_settings().resolve_path(get_settings().dossier_path)
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    nodes = [step.get("node") for step in on_disk.get("workflow_trace") or []]
    assert "persist" in nodes


def test_llm_attack_proposals_stay_inside_cited_candidates(monkeypatch) -> None:
    pack = load_pack_by_name()
    chain = correlate_chain(pack.events, metadata=pack.metadata)
    timeline = build_timeline(
        incident_id="main",
        events=chain.events,
        metadata=pack.metadata,
    )
    findings = map_techniques_onto_findings(
        build_findings_for_incident(incident_id="main", timeline=timeline),
        pack.events,
        metadata=pack.metadata,
    )
    finding = next(item for item in findings if item.attack_techniques)
    existing = {tech.technique_id for tech in finding.attack_techniques}

    monkeypatch.setattr(investigation_llm, "investigation_llm_enabled", lambda: True)
    monkeypatch.setattr(
        investigation_llm,
        "_invoke_json",
        lambda *_args, **_kwargs: {
            "proposals": [
                {
                    "finding_id": finding.finding_id,
                    "technique_ids": ["T1123", "T1059"],
                }
            ]
        },
    )
    updated = investigation_llm.propose_attack_techniques(
        findings,
        pack.events,
        pack.metadata,
    )
    mapped = next(item for item in updated if item.finding_id == finding.finding_id)
    ids = {tech.technique_id for tech in mapped.attack_techniques}
    assert "T1123" not in ids
    assert existing <= ids


def test_high_level_query_skips_evidence_tools(monkeypatch) -> None:
    state = build_investigation(user_id="unit-high-level")
    inc = state.incidents[0]
    valid_cite = inc.timeline[0].citations[0]
    seen_bind: list[bool] = []

    def _fake_bedrock(messages, *, bind_tools: bool = True):
        seen_bind.append(bind_tools)
        assert any("frozen dossier" in str(getattr(msg, "content", "")) for msg in messages)
        return AIMessage(
            content=json.dumps(
                {
                    "message": f"Executive summary cites the opening activity ({valid_cite.ref_id}).",
                    "citations": [
                        {"ref_type": valid_cite.ref_type.value, "ref_id": valid_cite.ref_id}
                    ],
                    "panel_focus": "timeline",
                }
            )
        )

    monkeypatch.setattr(chat_graph, "_invoke_bedrock_turn", _fake_bedrock)
    res = chat_graph.run_chat_with_trace(
        state=state,
        user_role=UserRole.CISO,
        message="Brief me on business impact",
    )
    assert seen_bind == [False]
    nodes = [step.get("node") for step in res.workflow_trace]
    assert nodes[0] == "hydrate"
    assert "route" in nodes
    assert "retrieve" not in nodes
    assert nodes[-1] == "verify"
