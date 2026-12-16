"""SourceAlert — data-model.md"""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class SourceAlert(BaseModel):
    """Alert raised by a source system; alert_id is never rewritten."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(..., min_length=1, description="data-model.md SourceAlert.alert_id")
    scenario_id: str | None = Field(
        default=None, description="data-model.md SourceAlert.scenario_id"
    )
    name: str = Field(..., min_length=1, description="data-model.md SourceAlert name")
    severity: str = Field(..., min_length=1, description="data-model.md SourceAlert severity")
    timestamp: datetime | None = Field(
        default=None, description="data-model.md SourceAlert timestamp"
    )
    related_event_ids: list[str] = Field(
        default_factory=list,
        description="data-model.md SourceAlert.related_event_ids",
    )
    source_system: str = Field(
        default="", description="data-model.md SourceAlert.source_system"
    )
    in_context_pad: bool = Field(
        default=False,
        description="True when alert falls in context pad outside selected focus",
    )
