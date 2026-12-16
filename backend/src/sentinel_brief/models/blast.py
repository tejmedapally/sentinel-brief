"""BlastRadiusItem — data-model.md (US3)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinel_brief.models.citation import Citation
from sentinel_brief.models.enums import BlastKind


class BlastRadiusItem(BaseModel):
    """Host or account in the blast radius with citations."""

    model_config = ConfigDict(extra="forbid")

    kind: BlastKind
    value: str = Field(..., min_length=1)
    incident_id: str = Field(..., min_length=1)
    citations: list[Citation] = Field(default_factory=list)

    @model_validator(mode="after")
    def _require_citations(self) -> BlastRadiusItem:
        if not self.citations:
            raise ValueError("BlastRadiusItem must include at least one citation")
        return self
