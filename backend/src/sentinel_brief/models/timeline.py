"""TimelineEntry — data-model.md"""

from pydantic import BaseModel, ConfigDict, Field, field_validator

from sentinel_brief.models.citation import Citation
from sentinel_brief.models.enums import TimelinePhase


class TimelineEntry(BaseModel):
    """Cited chronological step for an incident."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(
        ..., min_length=1, description="data-model.md TimelineEntry.incident_id"
    )
    order: int = Field(
        ..., ge=0, description="data-model.md TimelineEntry order"
    )
    phase: TimelinePhase = Field(
        ..., description="data-model.md TimelineEntry phase"
    )
    summary: str = Field(
        ..., min_length=1, description="data-model.md TimelineEntry.summary"
    )
    executive_summary: str = Field(
        default="",
        description="Board-oriented narrative from the same cited facts (no LLM)",
    )
    citations: list[Citation] = Field(
        ...,
        min_length=1,
        description="data-model.md TimelineEntry.citations (≥1)",
    )

    @field_validator("citations")
    @classmethod
    def require_citations(cls, value: list[Citation]) -> list[Citation]:
        if not value:
            raise ValueError("TimelineEntry.citations must contain ≥1 citation")
        return value
