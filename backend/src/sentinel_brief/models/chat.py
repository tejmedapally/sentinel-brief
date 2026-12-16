"""ChatTurn — data-model.md (US4)."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from sentinel_brief.models.citation import Citation


class ChatRole(StrEnum):
    """data-model.md ChatTurn.role"""

    USER = "user"
    ASSISTANT = "assistant"


class PanelFocus(StrEnum):
    """data-model.md ChatTurn.panel_focus / API panel_focus."""

    TIMELINE = "timeline"
    BLAST_RADIUS = "blast_radius"
    PROVENANCE = "provenance"
    ATTACK = "attack"
    GAPS = "gaps"


class FocusTarget(BaseModel):
    """Deep-link into a panel detail row (technique / host / account)."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["technique", "host", "account"]
    id: str = Field(..., min_length=1)


class ChatTurn(BaseModel):
    """One chat message in an investigation conversation."""

    model_config = ConfigDict(extra="forbid")

    role: ChatRole
    message: str = Field(..., min_length=1)
    incident_id: str = Field(..., min_length=1)
    citations: list[Citation] = Field(default_factory=list)
    panel_focus: PanelFocus | None = None
    focus_target: FocusTarget | None = None
    template_id: str | None = None
    template_version: str | None = None
