"""Citation — data-model.md"""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from sentinel_brief.models.enums import CitationRefType, SourceType


class Citation(BaseModel):
    """Reference to an evidence event or source alert."""

    model_config = ConfigDict(extra="forbid")

    ref_type: CitationRefType = Field(
        ..., description="data-model.md Citation.ref_type"
    )
    ref_id: str = Field(..., min_length=1, description="data-model.md Citation.ref_id")
    source_type: SourceType | None = Field(
        default=None, description="data-model.md Citation.source_type (events)"
    )
    timestamp: datetime = Field(..., description="data-model.md Citation.timestamp")
    in_context_pad: bool = Field(
        default=False,
        description="data-model.md Citation.in_context_pad / Context-pad labeling",
    )
