"""Investigation build/state routes per contracts/api-openapi.yaml (T023)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinel_brief.api.deps import CurrentUser
from sentinel_brief.correlate.build import (
    build_investigation_with_trace,
    get_cached_api_dict,
)
from sentinel_brief.correlate.citations import resolve_citation, resolved_to_dict
from sentinel_brief.models import Citation, CitationRefType
from sentinel_brief.models.enums import SourceType

router = APIRouter(prefix="/investigations", tags=["investigations"])


class BuildRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    window_start: datetime | None = None
    window_end: datetime | None = None
    context_pad_minutes: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def _window_order(self) -> BuildRequest:
        if (
            self.window_start is not None
            and self.window_end is not None
            and self.window_end < self.window_start
        ):
            raise ValueError("window_end must be >= window_start")
        return self


class ResolveCitationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ref_type: CitationRefType
    ref_id: str = Field(..., min_length=1)
    source_type: SourceType | None = None
    timestamp: datetime
    in_context_pad: bool = False


@router.post("/build", status_code=status.HTTP_200_OK, summary="Build investigation")
def investigations_build(
    user: CurrentUser,
    body: BuildRequest | None = None,
) -> dict[str, Any]:
    req = body or BuildRequest()
    try:
        result = build_investigation_with_trace(
            user_id=user.user_id,
            window_start=req.window_start,
            window_end=req.window_end,
            context_pad_minutes=req.context_pad_minutes,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    # Cached payload already includes workflow_trace
    payload = get_cached_api_dict(user_id=user.user_id) or {}
    if "workflow_trace" not in payload:
        payload["workflow_trace"] = result.workflow_trace
    return payload


@router.get("/state", summary="Get cached investigation")
def investigations_state(
    user: CurrentUser,
    incident_id: str | None = Query(default=None),
) -> dict[str, Any]:
    try:
        payload = get_cached_api_dict(
            user_id=user.user_id,
            incident_id=incident_id,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Investigation not built yet",
        )
    return payload


@router.post(
    "/citations/resolve",
    status_code=status.HTTP_200_OK,
    summary="Resolve a citation to event or alert",
)
def citations_resolve(
    user: CurrentUser,
    body: ResolveCitationRequest,
) -> dict[str, Any]:
    _ = user
    citation = Citation(
        ref_type=body.ref_type,
        ref_id=body.ref_id,
        source_type=body.source_type,
        timestamp=body.timestamp,
        in_context_pad=body.in_context_pad,
    )
    resolved = resolve_citation(citation)
    if not resolved.found:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Citation not found: {body.ref_type.value}:{body.ref_id}",
        )
    return resolved_to_dict(resolved)
