"""Unit tests for the two-phase investigation pipeline."""

from __future__ import annotations

import json

import pytest
from langchain_core.messages import AIMessage

from sentinel_brief.agents import graph as chat_graph
from sentinel_brief.agents import investigation_llm
from sentinel_brief.attack.catalogue import get_attack_catalogue
from sentinel_brief.config import get_settings
from sentinel_brief.correlate.build import build_investigation
from sentinel_brief.correlate.chain import correlate_chain
from sentinel_brief.correlate.dossier_store import load_persisted_dossier
from sentinel_brief.correlate.graph import build_entity_graph, graph_slice
from sentinel_brief.mcp_evidence.tools import lookup_attack_technique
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


def test_attack_index_is_slim_and_shared_with_chat() -> None:
    catalogue = get_attack_catalogue()
    assert (catalogue.root / "attack_index.json").stat().st_size < 1_000_000
    looked = lookup_attack_technique(technique_id="t1059.001")["technique"]
    assert looked["name"] == "PowerShell"
    assert looked["description"]
    assert "Citation:" not in looked["description"]
    with pytest.raises(LookupError):
        lookup_attack_technique(technique_id="T9999.999")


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


def test_llm_can_only_change_summary_text(monkeypatch) -> None:
    state = build_investigation(user_id="unit-llm-prose-only")
    incident = state.incidents[0]
    finding = incident.findings[0]
    monkeypatch.setattr(investigation_llm, "investigation_llm_enabled", lambda: True)
    monkeypatch.setattr(
        investigation_llm,
        "_invoke_json",
        lambda *_args, **_kwargs: {
            "incident_summary": "New summary; the upload is not confirmed.",
            "exfiltration": {"status": "confirmed"},
            "findings": [
                {
                    "finding_id": finding.finding_id,
                    "title": "Invented title",
                    "summary": "New text.",
                    "attack_techniques": [{"technique_id": "T1123"}],
                },
                {"finding_id": "F-INVENTED", "summary": "Invented finding"},
            ],
        },
    )
    timeline, findings, summary = investigation_llm.synthesize_dossier_narratives(
        timeline=incident.timeline,
        findings=incident.findings,
        incident_summary=incident.summary,
        gaps=incident.gaps,
        exfiltration=incident.exfiltration,
    )
    assert summary == "New summary; the upload is not confirmed."
    assert timeline == incident.timeline
    assert findings[0] == finding.model_copy(update={"summary": "New text."})
    assert findings[1:] == incident.findings[1:]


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
