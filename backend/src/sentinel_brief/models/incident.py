"""Incident — data-model.md (US2/US3 scoped members)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from sentinel_brief.models.blast import BlastRadiusItem
from sentinel_brief.models.finding import Finding
from sentinel_brief.models.gaps import CoverageGap
from sentinel_brief.models.timeline import TimelineEntry


class Incident(BaseModel):
    """Correlated case within a build; chat/panels scope to one active incident."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(
        ..., min_length=1, description="data-model.md Incident.incident_id"
    )
    title: str = Field(..., min_length=1, description="data-model.md Incident.title")
    severity_rank: int = Field(
        ..., description="data-model.md Incident.severity_rank (higher = default picker)"
    )
    is_default_candidate: bool = Field(
        default=False,
        description="data-model.md Incident.is_default_candidate",
    )
    summary: str = Field(default="", description="data-model.md Incident.summary")
    timeline: list[TimelineEntry] = Field(
        default_factory=list,
        description="data-model.md Incident timeline (TimelineEntry[])",
    )
    findings: list[Finding] = Field(
        default_factory=list,
        description="data-model.md Incident findings",
    )
    finding_ids: list[str] = Field(
        default_factory=list,
        description="data-model.md Incident finding_ids",
    )
    alert_ids: list[str] = Field(
        default_factory=list,
        description="data-model.md Incident alert_ids",
    )
    blast_radius: list[BlastRadiusItem] = Field(
        default_factory=list,
        description="data-model.md Incident blast radius",
    )
    gaps: list[CoverageGap] = Field(
        default_factory=list,
        description="data-model.md Incident coverage gaps",
    )
