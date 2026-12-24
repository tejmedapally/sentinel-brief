"""Unit tests for cyclic LangGraph chat: ReAct MCP tool loop, inline T-ID/ID gate, retry, and fail-closed errors."""

from __future__ import annotations

import json

import pytest
from langchain_core.messages import AIMessage, ToolMessage

from sentinel_brief.agents import graph as chat_graph
from sentinel_brief.correlate.build import build_investigation
from sentinel_brief.guardrails.citations import (
    CitationVerifyError,
    verify_assistant_citations,
)
from sentinel_brief.models import UserRole


def test_extract_message_text_handles_str_and_bedrock_blocks() -> None:
    assert chat_graph._extract_message_text('{"message": "ok"}') == '{"message": "ok"}'
    blocks = [
        {"type": "text", "text": '{"message": "ok",'},
        {"type": "text", "text": '"citations": []}'},
    ]
    assert chat_graph._extract_message_text(blocks) == '{"message": "ok",\n"citations": []}'


def test_inline_message_reference_and_tid_verification() -> None:
    state = build_investigation(user_id="unit-tid-check")
    inc = state.incidents[0]
    valid_cite = inc.timeline[0].citations[0]
    valid_raw = [{"ref_type": valid_cite.ref_type.value, "ref_id": valid_cite.ref_id}]

    # Valid event ID + mapped sub-technique T1059.001 + parent T1059 pass
    verified = verify_assistant_citations(
        state=state,
        incident_id=inc.incident_id,
        raw_citations=valid_raw,
        message=f"PowerShell execution ({valid_cite.ref_id}) maps to T1059.001 under T1059.",
    )
    assert len(verified) == 1

    # Unmapped technique T1486 fails closed
    with pytest.raises(CitationVerifyError, match="T1486"):
        verify_assistant_citations(
            state=state,
            incident_id=inc.incident_id,
            raw_citations=valid_raw,
            message=f"Activity ({valid_cite.ref_id}) mapped to T1486.",
        )

    # Invented inline EVT-9999 fails closed
    with pytest.raises(CitationVerifyError, match="EVT-9999"):
        verify_assistant_citations(
            state=state,
            incident_id=inc.incident_id,
            raw_citations=valid_raw,
            message="See EVT-9999 for lateral movement.",
        )

    # Invented inline ALT-9999 fails closed
    with pytest.raises(CitationVerifyError, match="ALT-9999"):
        verify_assistant_citations(
            state=state,
            incident_id=inc.incident_id,
            raw_citations=valid_raw,
            message="Triggered ALT-9999 on DC-01.",
        )


def test_react_multi_hop_tool_loop_executes_mcp_tools(monkeypatch) -> None:
    state = build_investigation(user_id="unit-react-test")
    inc = state.incidents[0]
    valid_cite = inc.timeline[0].citations[0]
    seen_messages: list[list] = []

    turns = [
        AIMessage(
            content="",
            tool_calls=[
                {
                    "id": "call-1",
                    "name": "search_events",
                    "args": {"username": "jdavis", "limit": 5},
                }
            ],
        ),
        AIMessage(
            content="",
            tool_calls=[
                {
                    "id": "call-2",
                    "name": "lookup_attack_technique",
                    "args": {"technique_id": "T1059.001"},
                }
            ],
        ),
        AIMessage(
            content=json.dumps(
                {
                    "message": f"Account jdavis triggered T1059.001 ({valid_cite.ref_id}).",
                    "citations": [
                        {"ref_type": valid_cite.ref_type.value, "ref_id": valid_cite.ref_id}
                    ],
                    "panel_focus": "attack",
                    "focus_target": {"kind": "technique", "id": "T1059.001"},
                }
            )
        ),
    ]

    def _fake_bedrock(messages, *, bind_tools: bool = True):
        seen_messages.append(list(messages))
        return turns.pop(0)

    monkeypatch.setattr(chat_graph, "_invoke_bedrock_turn", _fake_bedrock)
    res = chat_graph.run_chat_with_trace(
        state=state,
        user_role=UserRole.SOC_ANALYST,
        message="Which hosts did jdavis touch and what technique applies?",
    )
    assert len(seen_messages) == 3
    tool_msgs = [m for m in seen_messages[-1] if isinstance(m, ToolMessage)]
    assert len(tool_msgs) == 2
    assert '"note"' not in tool_msgs[0].content
    assert "PowerShell" in tool_msgs[1].content

    retrieve_steps = [s for s in res.workflow_trace if s.get("node") == "retrieve"]
    assert len(retrieve_steps) == 2
    assert retrieve_steps[0]["tools"] == ["search_events"]
    assert retrieve_steps[1]["tools"] == ["lookup_attack_technique"]
    assert res.turn.focus_target is not None
    assert res.turn.focus_target.id == "T1059.001"


def test_verify_self_correction_retry_succeeds_on_second_attempt(monkeypatch) -> None:
    state = build_investigation(user_id="unit-retry-ok")
    inc = state.incidents[0]
    valid_cite = inc.timeline[0].citations[0]
    calls = 0

    def _fake_bedrock(messages, *, bind_tools: bool = True):
        nonlocal calls
        calls += 1
        if calls == 1:
            return AIMessage(
                content=json.dumps(
                    {
                        "message": f"Suspicious script ({valid_cite.ref_id}) mapped to T1486.",
                        "citations": [
                            {"ref_type": valid_cite.ref_type.value, "ref_id": valid_cite.ref_id}
                        ],
                        "panel_focus": "attack",
                    }
                )
            )
        assert "T1486" in str(messages[-1].content)
        assert bind_tools is False
        return AIMessage(
            content=json.dumps(
                {
                    "message": f"Suspicious PowerShell ({valid_cite.ref_id}) mapped to T1059.001.",
                    "citations": [
                        {"ref_type": valid_cite.ref_type.value, "ref_id": valid_cite.ref_id}
                    ],
                    "panel_focus": "attack",
                }
            )
        )

    monkeypatch.setattr(chat_graph, "_invoke_bedrock_turn", _fake_bedrock)
    res = chat_graph.run_chat_with_trace(
        state=state,
        user_role=UserRole.SOC_ANALYST,
        message="What execution technique was used?",
    )
    assert calls == 2
    assert "T1059.001" in res.turn.message
    verify_steps = [s for s in res.workflow_trace if s.get("node") == "verify"]
    assert len(verify_steps) == 2
    assert verify_steps[0]["detail"].startswith("RETRY (1/1)")


def test_verify_fails_closed_after_max_retries(monkeypatch) -> None:
    state = build_investigation(user_id="unit-retry-fail")
    calls = 0

    def _always_bad(messages, *, bind_tools: bool = True):
        nonlocal calls
        calls += 1
        return AIMessage(
            content=json.dumps(
                {
                    "message": "Fabricated evidence EVT-9999.",
                    "citations": [{"ref_type": "event", "ref_id": "EVT-9999"}],
                    "panel_focus": "timeline",
                }
            )
        )

    monkeypatch.setattr(chat_graph, "_invoke_bedrock_turn", _always_bad)
    with pytest.raises(CitationVerifyError, match="EVT-9999"):
        chat_graph.run_chat_with_trace(
            state=state,
            user_role=UserRole.SOC_ANALYST,
            message="What happened?",
        )
    assert calls == 2


def test_timeline_overview_returns_brief_panel_link(monkeypatch) -> None:
    state = build_investigation(user_id="unit-brief-timeline")
    inc = state.incidents[0]
    valid_cite = inc.timeline[0].citations[0]
    dump = "\n".join(
        f"{idx}. Phase detail with command line and host WKSTN-07 ({valid_cite.ref_id})."
        for idx in range(1, 9)
    )

    def _fake_bedrock(messages, *, bind_tools: bool = True):
        return AIMessage(
            content=json.dumps(
                {
                    "message": dump,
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
        user_role=UserRole.SOC_ANALYST,
        message="Walk me through the full attack timeline from initial access to last observed activity.",
    )
    assert "Attack Brief → Chronology" in res.turn.message
    assert "1. Phase detail" not in res.turn.message
    assert res.turn.panel_focus is not None
    assert res.turn.panel_focus.value == "timeline"
    assert res.turn.citations


def test_initial_access_question_is_not_rewritten_as_timeline_overview(monkeypatch) -> None:
    state = build_investigation(user_id="unit-brief-initial-access")
    inc = state.incidents[0]
    valid_cite = inc.timeline[0].citations[0]
    dump = "\n".join(
        f"{idx}. Initial-access detail with command line and host WKSTN-07 ({valid_cite.ref_id})."
        for idx in range(1, 9)
    )

    def _fake_bedrock(messages, *, bind_tools: bool = True):
        return AIMessage(
            content=json.dumps(
                {
                    "message": dump,
                    "citations": [
                        {"ref_type": valid_cite.ref_type.value, "ref_id": valid_cite.ref_id}
                    ],
                    "panel_focus": "timeline",
                    "focus_target": {"kind": "technique", "id": "T1204.002"},
                }
            )
        )

    monkeypatch.setattr(chat_graph, "_invoke_bedrock_turn", _fake_bedrock)
    timeline = chat_graph.run_chat_with_trace(
        state=state,
        user_role=UserRole.SOC_ANALYST,
        message="Walk me through the full attack timeline from initial access to last observed activity.",
    )
    access = chat_graph.run_chat_with_trace(
        state=state,
        user_role=UserRole.SOC_ANALYST,
        message="What was the initial access vector and what evidence supports that conclusion?",
    )
    assert timeline.turn.message != access.turn.message
    assert "reconstructed path" in timeline.turn.message.lower()
    assert "Privilege escalation on FILE-SRV-02" in timeline.turn.message
    assert "EVT-0242" in timeline.turn.message
    assert "initial access is unconfirmed" in access.turn.message.lower()
    assert "GAP-INITIAL-ACCESS" in access.turn.message
    assert "GAP-NO-EMAIL" not in access.turn.message
    assert "T1204.002" in access.turn.message
    assert "WINWORD.EXE" in access.turn.message
    assert "1. Initial-access detail" not in access.turn.message
    assert access.turn.panel_focus is not None
    assert access.turn.panel_focus.value == "timeline"
    assert access.turn.citations
    assert access.turn.citations[0].ref_id == valid_cite.ref_id


def test_executive_summary_is_a_three_sentence_board_brief(monkeypatch) -> None:
    state = build_investigation(user_id="unit-brief-executive")
    inc = state.incidents[0]
    valid_cite = inc.timeline[0].citations[0]
    dump = "The cited path has 8 ATT&CK phases from execution on AUTH-SRV-01."

    def _fake_bedrock(messages, *, bind_tools: bool = True):
        return AIMessage(
            content=json.dumps(
                {
                    "message": dump,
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
        user_role=UserRole.SOC_ANALYST,
        message="Give me a 3-sentence executive summary suitable for a board briefing.",
    )
    text = res.turn.message
    sentences = [part.strip() for part in text.split(". ") if part.strip()]
    assert len(sentences) == 3
    assert "cited path has" not in text.lower()
    assert "WKSTN-07" in text
    assert "jdavis" in text
    assert "host" in text.lower()
    assert "ATT&CK" in text
    assert "initial access is unconfirmed" in text.lower()
    assert "external egress is not confirmed" in text.lower()
    assert "execution on AUTH-SRV-01" not in text
    assert "FILE-SRV-02" in text
    assert "cloud upload from WKSTN-07" not in text
    assert res.turn.panel_focus is not None
    assert res.turn.panel_focus.value == "timeline"
    assert res.turn.citations


def test_exfiltration_question_keeps_gap_disclaimer(monkeypatch) -> None:
    state = build_investigation(user_id="unit-brief-exfil")
    inc = state.incidents[0]
    valid_cite = inc.timeline[0].citations[0]
    dump = "\n".join(
        f"{idx}. Exfil detail with host FILE-SRV-02 ({valid_cite.ref_id})."
        for idx in range(1, 9)
    )

    def _fake_bedrock(messages, *, bind_tools: bool = True):
        return AIMessage(
            content=json.dumps(
                {
                    "message": dump,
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
        user_role=UserRole.SOC_ANALYST,
        message="Is there evidence of data exfiltration? If so, what was accessed and when?",
    )
    assert "exfil" in res.turn.message.lower() or "upload" in res.turn.message.lower()
    assert "GAP-EXFIL-EGRESS" in res.turn.message
    assert "7z.exe" in res.turn.message
    assert "finance-data" in res.turn.message
    assert "ext-drop-xf9q2" in res.turn.message
    assert "not named" not in res.turn.message
    assert "cited path has" not in res.turn.message.lower()
    assert "1. Exfil detail" not in res.turn.message
    assert res.turn.citations


@pytest.mark.parametrize(
    ("question", "expected", "forbidden"),
    [
        (
            "Which internal hosts did the attacker move to after the initial foothold?",
            ["Initial foothold: WKSTN-07", "AUTH-SRV-01 at 11:22 UTC", "FILE-SRV-02 at 13:11 UTC"],
            ["Blast radius covers"],
        ),
        (
            "What should the incident response team do in the next 2 hours to contain this?",
            ["2 hours", "Isolate", "reset", "185.220.101.45", "ext-drop-xf9q2", "EVT-0226"],
            [],
        ),
        (
            "Which MITRE ATT&CK techniques did the attacker use? List them with technique IDs.",
            ["Privilege escalation: T1543.003", "T1567.002", "T1003.001"],
            ["including"],
        ),
        (
            "Where are the gaps in our log coverage that limit your confidence in this reconstruction?",
            ["GAP-INITIAL-ACCESS", "GAP-SCHEMA-LOGON", "GAP-EXFIL-EGRESS"],
            ["EVT-0019"],
        ),
    ],
)
def test_stock_questions_answer_from_cited_evidence(
    monkeypatch, question: str, expected: list[str], forbidden: list[str]
) -> None:
    state = build_investigation(user_id="unit-brief-evidence")
    valid_cite = state.incidents[0].timeline[0].citations[0]

    def _fake_bedrock(messages, *, bind_tools: bool = True):
        return AIMessage(
            content=json.dumps(
                {
                    "message": "Short model draft.",
                    "citations": [
                        {"ref_type": valid_cite.ref_type.value, "ref_id": valid_cite.ref_id}
                    ],
                }
            )
        )

    monkeypatch.setattr(chat_graph, "_invoke_bedrock_turn", _fake_bedrock)
    res = chat_graph.run_chat_with_trace(
        state=state, user_role=UserRole.SOC_ANALYST, message=question
    )
    for token in expected:
        assert token in res.turn.message
    for token in forbidden:
        assert token not in res.turn.message
    assert res.turn.citations


def test_bedrock_error_fails_loudly(monkeypatch) -> None:
    def _boom(*_args, **_kwargs):
        raise RuntimeError("simulated bedrock outage")

    monkeypatch.setattr(chat_graph, "_invoke_bedrock_turn", _boom)
    state = build_investigation(user_id="unit-bedrock-err")
    with pytest.raises(CitationVerifyError, match="Bedrock narrate failed"):
        chat_graph.run_chat_with_trace(
            state=state,
            user_role=UserRole.SOC_ANALYST,
            message="What happened first?",
        )
