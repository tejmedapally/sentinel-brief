"""LangGraph chat: pack IR → MCP retrieve → synthesise → verify citations."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph

from sentinel_brief.agents.context import pack_active_context, pack_context_json
from sentinel_brief.agents.narrate_offline import narrate_offline
from sentinel_brief.agents.prompts.loader import load_role_template
from sentinel_brief.agents.retrieve import retrieve_for_question
from sentinel_brief.agents.workflow_trace import step
from sentinel_brief.config import get_settings
from sentinel_brief.guardrails.citations import CitationVerifyError, verify_assistant_citations
from sentinel_brief.guardrails.tool_guards import sanitize_tool_payload
from sentinel_brief.models import (
    ChatTurn,
    ChatRole,
    Citation,
    FocusTarget,
    InvestigationState,
    PanelFocus,
    UserRole,
)

_JSON_FENCE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


class ChatGraphState(TypedDict, total=False):
    question: str
    role: str
    incident_id: str
    context: dict[str, Any]
    context_json: str
    # Opaque: InvestigationState for verify node (not serialized to LLM)
    investigation_state: InvestigationState
    retrieve_result: dict[str, Any]
    template_id: str
    template_version: str
    draft: dict[str, Any]
    message: str
    citations: list[Citation]
    panel_focus: str | None
    focus_target: dict[str, Any] | None
    enrichment_notice: str | None
    workflow_trace: list[dict[str, Any]]
    error: str | None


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


def _bedrock_creds_available() -> bool:
    try:
        import boto3

        session = boto3.Session()
        return session.get_credentials() is not None
    except Exception:  # noqa: BLE001
        return False


def _should_use_bedrock(mode: str) -> bool:
    if mode == "offline":
        return False
    if mode == "bedrock":
        return True
    return _bedrock_creds_available()


def _narrate_bedrock(
    *,
    question: str,
    context_json: str,
    role: UserRole,
    template_body: str,
) -> dict[str, Any]:
    settings = get_settings()
    from langchain_aws import ChatBedrockConverse
    from langchain_core.messages import HumanMessage, SystemMessage

    llm = ChatBedrockConverse(
        model=settings.bedrock_model_id_narrate,
        region_name=settings.bedrock_region,
        temperature=0,
    )
    safe_context = sanitize_tool_payload(json.loads(context_json))
    messages = [
        SystemMessage(content=template_body),
        HumanMessage(
            content=(
                f"User question:\n{question}\n\n"
                f"Investigation context (JSON):\n{json.dumps(safe_context, indent=2)}"
            )
        ),
    ]
    result = llm.invoke(messages)
    content = result.content if isinstance(result.content, str) else str(result.content)
    return _parse_narrate_json(content)


def _node_pack(state: ChatGraphState) -> ChatGraphState:
    trace = list(state.get("workflow_trace") or [])
    context = state.get("context") or {}
    context_json = state.get("context_json") or "{}"
    trace.append(
        step(
            "pack",
            tools=["pack_active_context"],
            detail="Pack structured InvestigationState IR for active incident",
            counts={
                "allowed_citations": len(context.get("allowed_citations") or []),
                "timeline": len((context.get("incident") or {}).get("timeline") or []),
            },
        )
    )
    return {
        "context": context,
        "context_json": context_json,
        "workflow_trace": trace,
        "error": None,
    }


def _node_retrieve(state: ChatGraphState) -> ChatGraphState:
    if state.get("error"):
        return {}
    trace = list(state.get("workflow_trace") or [])
    context = dict(state.get("context") or {})
    result = retrieve_for_question(
        question=state["question"],
        incident_id=state["incident_id"],
        context=context,
    )
    # Merge sanitized tool snippets into IR for synthesise
    context["tool_retrieve"] = sanitize_tool_payload(
        {
            "tool_calls": result.get("tool_calls") or [],
            "snippets": result.get("snippets") or [],
        }
    )
    context_json = json.dumps(context, indent=2, default=str)
    tools_used = sorted(
        {str(c.get("tool")) for c in (result.get("tool_calls") or []) if c.get("tool")}
    )
    trace.append(
        step(
            "retrieve",
            tools=tools_used or ["search_events"],
            detail="MCP evidence tool retrieve for question",
            counts={"tool_calls": len(result.get("tool_calls") or [])},
        )
    )
    return {
        "context": context,
        "context_json": context_json,
        "retrieve_result": result,
        "workflow_trace": trace,
    }


def _node_narrate(state: ChatGraphState) -> ChatGraphState:
    if state.get("error"):
        return {}
    trace = list(state.get("workflow_trace") or [])
    settings = get_settings()
    role = UserRole(state["role"])
    template = load_role_template(role)
    question = state["question"]
    context = state.get("context") or {}
    context_json = state.get("context_json") or "{}"
    mode = (settings.chat_mode or "auto").lower()

    draft: dict[str, Any]
    if _should_use_bedrock(mode):
        try:
            draft = _narrate_bedrock(
                question=question,
                context_json=context_json,
                role=role,
                template_body=template.body,
            )
        except Exception as exc:  # noqa: BLE001
            if mode == "bedrock":
                return {"error": f"Bedrock narrate failed: {exc}", "draft": {}}
            draft = narrate_offline(question=question, context=context, role=role)
    else:
        draft = narrate_offline(question=question, context=context, role=role)

    draft = sanitize_tool_payload(draft)
    trace.append(
        step(
            "synthesise",
            tools=["narrate_bedrock" if _should_use_bedrock(mode) else "narrate_offline"],
            detail="Role-aware answer from packed IR + tool retrieve",
        )
    )
    return {
        "draft": draft if isinstance(draft, dict) else {},
        "template_id": template.template_id,
        "template_version": template.template_version,
        "workflow_trace": trace,
        "error": None,
    }


def _node_verify(state: ChatGraphState) -> ChatGraphState:
    if state.get("error"):
        return {}
    trace = list(state.get("workflow_trace") or [])
    draft = state.get("draft") or {}
    message = str(draft.get("message") or "").strip()
    if not message:
        return {"error": "Narrate produced an empty message", "workflow_trace": trace}

    inv: InvestigationState | None = state.get("investigation_state")
    incident_id = state.get("incident_id") or ""
    raw_cites = draft.get("citations") or []
    if inv is None:
        return {"error": "Missing investigation state for verification", "workflow_trace": trace}

    try:
        citations = verify_assistant_citations(
            state=inv,
            incident_id=incident_id,
            raw_citations=raw_cites if isinstance(raw_cites, list) else [],
            require_non_empty=True,
        )
    except CitationVerifyError as exc:
        trace.append(
            step(
                "verify",
                tools=["verify_assistant_citations"],
                detail=f"FAIL: {exc}",
            )
        )
        return {"error": str(exc), "workflow_trace": trace}

    trace.append(
        step(
            "verify",
            tools=["verify_assistant_citations"],
            detail="Citations verified against InvestigationState",
            counts={"citations": len(citations)},
        )
    )
    focus_target = draft.get("focus_target")
    if focus_target is not None and not isinstance(focus_target, dict):
        focus_target = None
    return {
        "message": message,
        "citations": citations,
        "panel_focus": draft.get("panel_focus"),
        "focus_target": focus_target,
        "workflow_trace": trace,
        "error": None,
    }


def build_chat_graph():
    graph = StateGraph(ChatGraphState)
    graph.add_node("pack", _node_pack)
    graph.add_node("retrieve", _node_retrieve)
    graph.add_node("narrate", _node_narrate)
    graph.add_node("verify", _node_verify)
    graph.set_entry_point("pack")
    graph.add_edge("pack", "retrieve")
    graph.add_edge("retrieve", "narrate")
    graph.add_edge("narrate", "verify")
    graph.add_edge("verify", END)
    return graph.compile()


_GRAPH = None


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
    """Back-compat: return ChatTurn only."""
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
) -> ChatResult:
    """
    Execute pack → retrieve → synthesise → verify.
    Raises CitationVerifyError (422) or ValueError for not-ready / bad input.
    """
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
        }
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
