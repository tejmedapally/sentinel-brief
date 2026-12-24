"""Investigation list/build/state routes."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from sentinel_brief.api.deps import CurrentUser
from sentinel_brief.correlate.build import (
    build_investigation_with_trace,
    get_cached_api_dict,
    load_or_build_api_dict,
)
from sentinel_brief.correlate.citations import resolve_citation, resolved_to_dict
from sentinel_brief.models import Citation, CitationRefType, SourceType
from sentinel_brief.packs import list_investigation_packs, use_pack

router = APIRouter(prefix="/investigations", tags=["investigations"])


class BuildRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pack_name: str | None = None


class ResolveCitationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ref_type: CitationRefType
    ref_id: str = Field(..., min_length=1)
    source_type: SourceType | None = None
    timestamp: datetime
    pack_name: str | None = None


def _pack_error(exc: ValueError) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail=str(exc),
    )


@router.get("", summary="List available investigations")
def investigations_list(user: CurrentUser) -> dict[str, Any]:
    _ = user
    return {
        "investigations": [pack.as_api_dict() for pack in list_investigation_packs()],
    }


@router.post("/build", status_code=status.HTTP_200_OK, summary="Build investigation")
def investigations_build(
    user: CurrentUser,
    body: BuildRequest | None = None,
) -> dict[str, Any]:
    req = body or BuildRequest()
    try:
        with use_pack(req.pack_name) as pack_name:
            result = build_investigation_with_trace(
                user_id=user.user_id,
                pack_name=pack_name,
            )
            payload = get_cached_api_dict(user_id=user.user_id, pack_name=pack_name) or {}
    except ValueError as exc:
        raise _pack_error(exc) from exc
    if "workflow_trace" not in payload:
        payload["workflow_trace"] = result.workflow_trace
    return payload


@router.get("/state", summary="Get cached investigation")
def investigations_state(
    user: CurrentUser,
    pack_name: str | None = None,
) -> dict[str, Any]:
    try:
        with use_pack(pack_name) as selected:
            return load_or_build_api_dict(user_id=user.user_id, pack_name=selected)
    except ValueError as exc:
        raise _pack_error(exc) from exc


@router.post(
    "/citations/resolve",
    status_code=status.HTTP_200_OK,
    summary="Resolve a citation to an event",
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
    )
    try:
        with use_pack(body.pack_name):
            resolved = resolve_citation(citation)
    except ValueError as exc:
        raise _pack_error(exc) from exc
    if not resolved.found:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Citation not found: {body.ref_type.value}:{body.ref_id}",
        )
    return resolved_to_dict(resolved)
