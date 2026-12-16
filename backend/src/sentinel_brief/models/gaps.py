"""CoverageGap — data-model.md (US3)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from sentinel_brief.models.enums import EnrichmentOutcome


class CoverageGap(BaseModel):
    """Explicit coverage limit that may constrain confidence."""

    model_config = ConfigDict(extra="forbid")

    gap_id: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    limits_confidence_for: list[str] = Field(
        default_factory=list,
        description="Optional finding_id / phase refs this gap limits",
    )
    enrichment_attempted: bool = False
    enrichment_outcome: EnrichmentOutcome = EnrichmentOutcome.NOT_RUN
