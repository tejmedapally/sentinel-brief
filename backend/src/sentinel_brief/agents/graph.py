"""LangGraph chat: hydrate → route → bounded Bedrock ReAct MCP tool loop → fail-closed verify (+1 retry)."""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Literal, TypedDict

from langchain_core.messages import (
    AIMessage,
    BaseMessage,
    HumanMessage,
    SystemMessage,
    ToolMessage,
)
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, StateGraph

from sentinel_brief.agents.brief_answer import compact_chat_answer
from sentinel_brief.agents.context import pack_active_context, pack_context_json
from sentinel_brief.agents.intent import infer_panel_focus, route_persona
from sentinel_brief.agents.prompts.loader import load_role_template
from sentinel_brief.agents.tools import get_chat_tool_map, get_chat_tools
from sentinel_brief.agents.workflow_trace import step
from sentinel_brief.config import get_settings
from sentinel_brief.correlate.dossier_store import load_persisted_dossier
from sentinel_brief.guardrails.citations import (
    CitationVerifyError,
    verify_assistant_citations,
)
from sentinel_brief.guardrails.tool_guards import sanitize_tool_payload
from sentinel_brief.mcp_evidence.store import get_evidence_pack
from sentinel_brief.models import (
    ChatRole,
    ChatTurn,
    Citation,
    FocusTarget,
    InvestigationState,
    PanelFocus,
    UserRole,
)
from sentinel_brief.observability.langsmith import investigation_trace_context

logger = logging.getLogger(__name__)

MAX_TOOL_ROUNDS = 4
MAX_VERIFY_RETRIES = 1

_JSON_FENCE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


def _extract_message_text(content: Any) -> str:
    """Normalize LangChain AIMessage.content (str or Bedrock Converse content blocks) to plain text."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                text = item.get("text")
                if isinstance(text, str):
                    parts.append(text)
        if parts:
            return "\n".join(parts)
    return str(content)


def _parse_narrate_json(text: str) -> dict[str, Any]:
    text = text.strip()
    fence = _JSON_FENCE.search(text)
    if fence:
        text = fence.group(1)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start >= 0 and end > start:
            return json.loads(text[start : end + 1])
        raise


class ChatGraphState(TypedDict, total=False):
    question: str
    role: str
    incident_id: str
    context: dict[str, Any]
    context_json: str
    # Opaque: InvestigationState for verify node (not serialized to LLM)
    investigation_state: InvestigationState
    routing: dict[str, str]
    canonical_event_index: dict[str, Any]
    template_id: str
    template_version: str
    messages: list[BaseMessage]
    tool_rounds: int
    pending_tool_calls: bool
    verify_retries: int
    verify_feedback: str | None
    parse_error: str | None
    draft: dict[str, Any]
    message: str
    citations: list[Citation]
    panel_focus: str | None
    focus_target: dict[str, Any] | None
    workflow_trace: list[dict[str, Any]]
    error: str | None


def _invoke_bedrock_turn(
    messages: list[BaseMessage],
    *,
    bind_tools: bool = True,
) -> AIMessage:
    """Invoke Amazon Bedrock Claude via Converse API (optionally with read-only MCP tools bound)."""
    settings = get_settings()
    from langchain_aws import ChatBedrockConverse

    llm = ChatBedrockConverse(
        model=settings.bedrock_model_id_narrate,
        region_name=settings.bedrock_region,
        temperature=0,
    )
    runnable = llm.bind_tools(get_chat_tools()) if bind_tools else llm
    result = runnable.invoke(messages)
    if isinstance(result, AIMessage):
        return result
    return AIMessage(content=_extract_message_text(getattr(result, "content", result)))


def _node_hydrate(state: ChatGraphState) -> ChatGraphState:
    trace = list(state.get("workflow_trace") or [])
    context = dict(state.get("context") or {})
    pack = get_evidence_pack()
    frozen = load_persisted_dossier() or {}
    event_index = dict(frozen.get("canonical_events") or {})
    if not event_index:
        event_index = {
            event.event_id: (
                event.canonical_event.model_dump(mode="json")
                if event.canonical_event is not None
                else dict(event.canonical or {})
            )
            for event in pack.events
        }
    trace.append(
        step(
            "hydrate",
            tools=["pack_active_context", "frozen_dossier", "canonical_event_index"],
            detail="Load frozen dossier and indexed CanonicalEvents into LangGraph memory",
            counts={
                "allowed_citations": len(context.get("allowed_citations") or []),
                "timeline": len((context.get("incident") or {}).get("timeline") or []),
                "canonical_events": len(event_index),
            },
        )
    )
    return {
        "context": context,
        "canonical_event_index": event_index,
        "context_json": state.get("context_json") or json.dumps(context, indent=2, default=str),
        "messages": [],
        "tool_rounds": 0,
        "pending_tool_calls": False,
        "verify_retries": 0,
        "verify_feedback": None,
        "parse_error": None,
        "workflow_trace": trace,
        "error": None,
    }


def _node_route(state: ChatGraphState) -> ChatGraphState:
    if state.get("error"):
        return {}
    trace = list(state.get("workflow_trace") or [])
    role = UserRole(state["role"])
    routing = route_persona(role, state.get("question") or "")
    trace.append(
        step(
            "route",
            tools=["route_persona"],
            detail=(
                f"Persona {routing['persona']} · {routing['query_type']} · "
                f"{routing['depth']} depth"
            ),
        )
    )
    return {
        "routing": routing,
        "workflow_trace": trace,
    }


def _node_agent(state: ChatGraphState) -> ChatGraphState:
    trace = list(state.get("workflow_trace") or [])
    role = UserRole(state["role"])
    template = load_role_template(role)
    messages: list[BaseMessage] = list(state.get("messages") or [])

    if not messages:
        safe_context = sanitize_tool_payload(json.loads(state.get("context_json") or "{}"))
        routing = state.get("routing") or {}
        routing_line = ""
        if routing:
            routing_line = (
                f"Response routing: persona={routing.get('persona')}; "
                f"query_type={routing.get('query_type')}; "
                f"depth={routing.get('depth')}.\n\n"
            )
        messages = [
            SystemMessage(content=template.body),
            HumanMessage(
                content=(
                    f"{routing_line}"
                    f"User question:\n{state['question']}\n\n"
                    f"Investigation context (JSON):\n{json.dumps(safe_context, indent=2)}"
                )
            ),
        ]

    verify_feedback = state.get("verify_feedback")
    if verify_feedback:
        messages.append(
            HumanMessage(
                content=(
                    f"Your previous JSON response failed verification: {verify_feedback}\n"
                    "Fix the issue using ONLY allowed event IDs from allowed_citations "
                    "and ATT&CK technique IDs mapped to the active incident. "
                    "Return ONLY the corrected JSON object."
                )
            )
        )

    tool_rounds = int(state.get("tool_rounds") or 0)
    routing = state.get("routing") or {}
    high_level = routing.get("path") == "high_level"
    allow_tools = (
        not high_level and tool_rounds < MAX_TOOL_ROUNDS and not verify_feedback
    )
    if high_level and not verify_feedback:
        messages.append(
            HumanMessage(
                content=(
                    "This is a high-level query. Answer from the frozen dossier only. "
                    "Do not call evidence tools. If a coverage gap applies, say so explicitly. "
                    "If the question asks for an executive or board summary, name at least "
                    "one affected hostname and include the word host, phase, or ATT&CK."
                )
            )
        )
    elif not allow_tools and tool_rounds >= MAX_TOOL_ROUNDS and not verify_feedback:
        messages.append(
            HumanMessage(
                content="Tool call budget reached. Return only the final JSON response now."
            )
        )

    try:
        ai_msg = _invoke_bedrock_turn(messages, bind_tools=allow_tools)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Bedrock narrate failed: %s", exc)
        return {
            "error": f"Bedrock narrate failed: {exc}",
            "pending_tool_calls": False,
            "verify_feedback": None,
            "draft": {},
            "workflow_trace": trace,
        }

    messages.append(ai_msg)
    tool_calls = list(getattr(ai_msg, "tool_calls", None) or [])
    if tool_calls and allow_tools:
        return {
            "messages": messages,
            "pending_tool_calls": True,
            "verify_feedback": None,
            "parse_error": None,
            "template_id": template.template_id,
            "template_version": template.template_version,
            "workflow_trace": trace,
        }

    raw_text = _extract_message_text(ai_msg.content)
    parse_error: str | None = None
    draft: dict[str, Any] = {}
    try:
        parsed = _parse_narrate_json(raw_text)
        if isinstance(parsed, dict):
            draft = sanitize_tool_payload(parsed)
        else:
            parse_error = "Narrate output JSON was not an object"
    except Exception as exc:  # noqa: BLE001
        parse_error = f"Narrate output was not valid JSON: {exc}"

    trace.append(
        step(
            "synthesise",
            tools=["narrate_bedrock"],
            detail=(
                "Role-aware synthesis after citation retry"
                if verify_feedback
                else "Role-aware answer from packed IR + ReAct MCP tools"
            ),
            counts={"tool_rounds": tool_rounds},
        )
    )
    return {
        "messages": messages,
        "draft": draft,
        "pending_tool_calls": False,
        "verify_feedback": None,
        "parse_error": parse_error,
        "template_id": template.template_id,
        "template_version": template.template_version,
        "workflow_trace": trace,
        "error": None,
    }


def _route_after_agent(state: ChatGraphState) -> Literal["tools", "verify", "__end__"]:
    if state.get("error"):
        return END
    if state.get("pending_tool_calls"):
        return "tools"
    return "verify"


def _node_tools(state: ChatGraphState) -> ChatGraphState:
    trace = list(state.get("workflow_trace") or [])
    messages: list[BaseMessage] = list(state.get("messages") or [])
    tool_rounds = int(state.get("tool_rounds") or 0) + 1
    tool_map = get_chat_tool_map()

    last = messages[-1] if messages else None
    tool_calls = list(getattr(last, "tool_calls", None) or [])
    called_names: list[str] = []

    for idx, tc in enumerate(tool_calls):
        name = str(tc.get("name") or "")
        args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
        call_id = str(tc.get("id") or f"call-{tool_rounds}-{idx}")
        called_names.append(name or "unknown")
        tool_obj = tool_map.get(name)
        if tool_obj is None:
            output = json.dumps({"error": f"Unknown read-only tool: {name}"})
        else:
            try:
                raw_out = tool_obj.invoke(args)
                output = raw_out if isinstance(raw_out, str) else json.dumps(
                    sanitize_tool_payload(raw_out), default=str
                )
            except Exception as exc:  # noqa: BLE001
                output = json.dumps({"error": f"Tool {name} failed: {exc}"})
        messages.append(ToolMessage(content=output, tool_call_id=call_id, name=name))

    trace.append(
        step(
            "retrieve",
            tools=sorted(set(called_names)) or ["search_events"],
            detail=f"ReAct MCP tool round {tool_rounds}",
            counts={"tool_calls": len(tool_calls), "round": tool_rounds},
        )
    )
    return {
        "messages": messages,
        "tool_rounds": tool_rounds,
        "pending_tool_calls": False,
        "workflow_trace": trace,
    }


def _node_verify(state: ChatGraphState) -> ChatGraphState:
    if state.get("error"):
        return {}
    trace = list(state.get("workflow_trace") or [])
    retries = int(state.get("verify_retries") or 0)

    def _fail_or_retry(reason: str) -> ChatGraphState:
        if retries < MAX_VERIFY_RETRIES:
            next_retry = retries + 1
            trace.append(
                step(
                    "verify",
                    tools=["verify_assistant_citations"],
                    detail=f"RETRY ({next_retry}/{MAX_VERIFY_RETRIES}): {reason}",
                )
            )
            return {
                "verify_retries": next_retry,
                "verify_feedback": reason,
                "parse_error": None,
                "error": None,
                "workflow_trace": trace,
            }
        trace.append(
            step(
                "verify",
                tools=["verify_assistant_citations"],
                detail=f"FAIL: {reason}",
            )
        )
        return {"verify_feedback": None, "error": reason, "workflow_trace": trace}

    parse_error = state.get("parse_error")
    if parse_error:
        return _fail_or_retry(parse_error)

    draft = state.get("draft") or {}
    message = str(draft.get("message") or "").strip()
    if not message:
        return _fail_or_retry("Narrate produced an empty message")

    inv: InvestigationState | None = state.get("investigation_state")
    incident_id = state.get("incident_id") or ""
    raw_cites = draft.get("citations") or []
    if inv is None:
        return {
            "verify_feedback": None,
            "error": "Missing investigation state for verification",
            "workflow_trace": trace,
        }

    try:
        citations = verify_assistant_citations(
            state=inv,
            incident_id=incident_id,
            raw_citations=raw_cites if isinstance(raw_cites, list) else [],
            require_non_empty=True,
            message=message,
        )
        incident = next((item for item in inv.incidents if item.incident_id == incident_id), None)
        if incident is not None:
            gap_ids = {gap.gap_id for gap in incident.gaps}
            blob = message.lower()
            has_disclaimer = any(
                token in blob
                for token in (
                    "cannot confirm",
                    "not confirmed",
                    "unconfirmed",
                    "gap",
                    "no matching",
                )
            )
            if (
                "GAP-EXFIL-EGRESS" in gap_ids
                and "confirm" in blob
                and "exfil" in blob
                and not has_disclaimer
            ):
                raise CitationVerifyError(
                    "Answer claims confirmed exfiltration without the egress gap disclaimer"
                )
    except CitationVerifyError as exc:
        return _fail_or_retry(str(exc))

    role = UserRole(state["role"])
    message, citations = compact_chat_answer(
        state=inv,
        incident_id=incident_id,
        role=role,
        question=state.get("question") or "",
        message=message,
        citations=citations,
        events={event.event_id: event for event in get_evidence_pack().events},
    )
    try:
        citations = verify_assistant_citations(
            state=inv,
            incident_id=incident_id,
            raw_citations=[
                {"ref_type": cite.ref_type.value, "ref_id": cite.ref_id}
                for cite in citations
            ],
            require_non_empty=True,
            message=message,
        )
    except CitationVerifyError as exc:
        return _fail_or_retry(str(exc))

    trace.append(
        step(
            "verify",
            tools=["verify_assistant_citations"],
            detail="Citations and inline EVT/ALT/T-ID references verified against the hydrated dossier",
            counts={"citations": len(citations)},
        )
    )
    focus_target = draft.get("focus_target")
    if focus_target is not None and not isinstance(focus_target, dict):
        focus_target = None
    panel_focus = infer_panel_focus(state.get("question") or "") or draft.get("panel_focus")
    return {
        "message": message,
        "citations": citations,
        "panel_focus": panel_focus,
        "focus_target": focus_target,
        "verify_feedback": None,
        "workflow_trace": trace,
        "error": None,
    }


def _route_after_verify(state: ChatGraphState) -> Literal["agent", "__end__"]:
    return "agent" if state.get("verify_feedback") else END


def build_chat_graph():
    graph = StateGraph(ChatGraphState)
    graph.add_node("hydrate", _node_hydrate)
    graph.add_node("route", _node_route)
    graph.add_node("agent", _node_agent)
    graph.add_node("tools", _node_tools)
    graph.add_node("verify", _node_verify)

    graph.set_entry_point("hydrate")
    graph.add_edge("hydrate", "route")
    graph.add_edge("route", "agent")
    graph.add_conditional_edges(
        "agent",
        _route_after_agent,
        {"tools": "tools", "verify": "verify", END: END},
    )
    graph.add_edge("tools", "agent")
    graph.add_conditional_edges(
        "verify",
        _route_after_verify,
        {"agent": "agent", END: END},
    )
    return graph.compile(checkpointer=_CHECKPOINTER)


_GRAPH = None
_CHECKPOINTER = MemorySaver()


def get_chat_graph():
    global _GRAPH
    if _GRAPH is None:
        _GRAPH = build_chat_graph()
    return _GRAPH


@dataclass
class ChatResult:
    turn: ChatTurn
    workflow_trace: list[dict[str, Any]] = field(default_factory=list)


def run_chat(
    *,
    state: InvestigationState,
    user_role: UserRole,
    message: str,
    incident_id: str | None = None,
) -> ChatTurn:
    return run_chat_with_trace(
        state=state,
        user_role=user_role,
        message=message,
        incident_id=incident_id,
    ).turn


def run_chat_with_trace(
    *,
    state: InvestigationState,
    user_role: UserRole,
    message: str,
    incident_id: str | None = None,
    user_id: str | None = None,
) -> ChatResult:
    """Execute hydrate → route → optional retrieval → grounded synthesis → verify."""
    if not message or not str(message).strip():
        raise ValueError("message is required")
    if not state.incidents:
        raise LookupError("Investigation not ready")

    active = incident_id or state.active_incident_id
    if not active:
        raise LookupError("Investigation not ready")
    if active not in {i.incident_id for i in state.incidents}:
        raise ValueError(f"Unknown incident_id: {active}")

    context = pack_active_context(state, incident_id=active)
    context_json = pack_context_json(state, incident_id=active)
    template = load_role_template(user_role)

    with investigation_trace_context(
        user_id=user_id,
        role=user_role.value,
        template_id=template.template_id,
        template_version=template.template_version,
        incident_id=active,
        investigation_id=state.investigation_id,
        tags=["chat", user_role.value],
        extra={"workflow": "chat_graph"},
    ):
        result = get_chat_graph().invoke(
            {
                "question": message.strip(),
                "role": user_role.value,
                "incident_id": active,
                "context": context,
                "context_json": context_json,
                "investigation_state": state,
                "template_id": template.template_id,
                "template_version": template.template_version,
                "workflow_trace": [],
            },
            config={
                "configurable": {
                    "thread_id": f"{state.investigation_id}:{active}:{user_role.value}"
                }
            },
        )

    trace = list(result.get("workflow_trace") or [])
    if result.get("error"):
        raise CitationVerifyError(str(result["error"]))

    citations = result.get("citations") or []
    if not isinstance(citations, list) or not citations:
        raise CitationVerifyError("Verifier returned no citations")

    focus_raw = result.get("panel_focus")
    panel_focus: PanelFocus | None = None
    if focus_raw and str(focus_raw).lower() not in {"null", "none", ""}:
        try:
            panel_focus = PanelFocus(str(focus_raw))
        except ValueError:
            panel_focus = None

    focus_target: FocusTarget | None = None
    raw_target = result.get("focus_target")
    if isinstance(raw_target, dict):
        try:
            focus_target = FocusTarget.model_validate(raw_target)
        except Exception:
            focus_target = None

    turn = ChatTurn(
        role=ChatRole.ASSISTANT,
        message=str(result.get("message") or "").strip(),
        incident_id=active,
        citations=citations,
        panel_focus=panel_focus,
        focus_target=focus_target,
        template_id=result.get("template_id") or template.template_id,
        template_version=result.get("template_version") or template.template_version,
    )
    return ChatResult(turn=turn, workflow_trace=trace)
