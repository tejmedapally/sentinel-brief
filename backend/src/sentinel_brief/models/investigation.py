"""InvestigationState — data-model.md"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinel_brief.models.alert import SourceAlert
from sentinel_brief.models.incident import Incident


class InvestigationState(BaseModel):
    """Cached build for a focus window + context pad."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: str = Field(
        ...,
        min_length=1,
        description="data-model.md InvestigationState.investigation_id",
    )
    window_start: datetime = Field(
        ..., description="data-model.md InvestigationState.window_start (focus)"
    )
    window_end: datetime = Field(
        ..., description="data-model.md InvestigationState.window_end (focus)"
    )
    context_pad_minutes: int = Field(
        ...,
        ge=0,
        description="data-model.md InvestigationState.context_pad_minutes",
    )
    query_start: datetime = Field(
        ..., description="data-model.md InvestigationState.query_start"
    )
    query_end: datetime = Field(
        ..., description="data-model.md InvestigationState.query_end"
    )
    evidence_hash: str = Field(
        ...,
        min_length=1,
        description="data-model.md InvestigationState.evidence_hash",
    )
    built_at: datetime = Field(
        ..., description="data-model.md InvestigationState.built_at"
    )
    incidents: list[Incident] = Field(
        default_factory=list,
        description="data-model.md InvestigationState.incidents",
    )
    active_incident_id: str | None = Field(
        default=None,
        description="data-model.md InvestigationState.active_incident_id",
    )
    all_alerts: list[SourceAlert] = Field(
        default_factory=list,
        description="data-model.md InvestigationState.all_alerts (query window)",
    )
    enrichment_notice: str | None = Field(
        default=None,
        description="data-model.md InvestigationState.enrichment_notice",
    )
    attack_catalogue_version: str = Field(
        ...,
        min_length=1,
        description="data-model.md InvestigationState.attack_catalogue_version",
    )

    @model_validator(mode="after")
    def _validate_window_and_active(self) -> InvestigationState:
        if self.window_end < self.window_start:
            raise ValueError("window_end must be >= window_start")
        if self.query_end < self.query_start:
            raise ValueError("query_end must be >= query_start")
        if self.incidents:
            ids = {i.incident_id for i in self.incidents}
            if self.active_incident_id is None:
                raise ValueError(
                    "active_incident_id is required when incidents is non-empty"
                )
            if self.active_incident_id not in ids:
                raise ValueError(
                    "active_incident_id must reference an incident in incidents"
                )
        return self
