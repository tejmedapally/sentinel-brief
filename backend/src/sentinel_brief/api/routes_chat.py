"""POST /chat — role-aware Q&A over cached InvestigationState (T045)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from sentinel_brief.agents.graph import run_chat_with_trace
from sentinel_brief.api.deps import CurrentUser
from sentinel_brief.correlate.build import (
    get_cached_investigation,
    load_or_build_api_dict,
)
from sentinel_brief.guardrails.citations import CitationVerifyError
from sentinel_brief.models import UserRole
from sentinel_brief.packs import use_pack

router = APIRouter(tags=["chat"])


class ChatRequestBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str = Field(..., min_length=1)
    incident_id: str | None = None
    pack_name: str | None = None


@router.post("/chat", status_code=status.HTTP_200_OK, summary="Ask investigation question")
def chat(user: CurrentUser, body: ChatRequestBody) -> dict[str, Any]:
    role = UserRole(user.role) if not isinstance(user.role, UserRole) else user.role
    try:
        with use_pack(body.pack_name) as pack_name:
            load_or_build_api_dict(user_id=user.user_id, pack_name=pack_name)
            state = get_cached_investigation(user_id=user.user_id, pack_name=pack_name)
            if state is None or not state.incidents:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Investigation not ready",
                )
            result = run_chat_with_trace(
                state=state,
                user_role=role,
                message=body.message,
                incident_id=body.incident_id,
                user_id=user.user_id,
            )
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc) or "Investigation not ready",
        ) from exc
    except CitationVerifyError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    turn = result.turn
    return {
        "message": turn.message,
        "incident_id": turn.incident_id,
        "citations": [c.model_dump(mode="json") for c in turn.citations],
        "panel_focus": turn.panel_focus.value if turn.panel_focus else None,
        "focus_target": (
            turn.focus_target.model_dump(mode="json") if turn.focus_target else None
        ),
        "role": role.value,
        "template_id": turn.template_id,
        "template_version": turn.template_version,
        "workflow_trace": result.workflow_trace,
    }
