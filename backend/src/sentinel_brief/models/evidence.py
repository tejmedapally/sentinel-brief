"""EvidenceEvent — data-model.md"""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from sentinel_brief.models.enums import RetrievalKind, SourceType


class EvidenceEvent(BaseModel):
    """Normalized SIEM event after note stripped."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(..., min_length=1, description="data-model.md EvidenceEvent.event_id")
    source_type: SourceType = Field(
        ..., description="data-model.md EvidenceEvent.source_type"
    )
    timestamp: datetime = Field(..., description="data-model.md EvidenceEvent.timestamp")
    event_name: str = Field(
        ..., min_length=1, description="data-model.md EvidenceEvent.event_name"
    )
    raw_fields: dict[str, Any] = Field(
        default_factory=dict, description="data-model.md EvidenceEvent.raw_fields"
    )
    retrieval: RetrievalKind = Field(
        default=RetrievalKind.PRIMARY,
        description="data-model.md EvidenceEvent.retrieval",
    )
    in_context_pad: bool = Field(
        default=False,
        description="True when timestamp is outside focus window but inside query pad",
    )

    @field_validator("raw_fields")
    @classmethod
    def reject_note(cls, value: dict[str, Any]) -> dict[str, Any]:
        if "note" in value:
            raise ValueError("raw_fields must not contain note (FR-004)")
        return value
