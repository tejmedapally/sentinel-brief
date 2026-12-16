"""Finding — data-model.md (US2 provenance)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinel_brief.models.citation import Citation
from sentinel_brief.models.enums import (
    FindingConfidence,
    FindingOrigin,
    TechniqueEvidencing,
)


class AttackTechniqueRef(BaseModel):
    """ATT&CK technique reference on a finding (populated in US3)."""

    model_config = ConfigDict(extra="forbid")

    technique_id: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1)
    evidencing: TechniqueEvidencing


class Finding(BaseModel):
    """Investigation or source-system finding with origin + citations."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(..., min_length=1)
    incident_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    summary: str = Field(default="")
    origin: FindingOrigin
    confidence: FindingConfidence
    confidence_reason: str = Field(..., min_length=1)
    citations: list[Citation] = Field(default_factory=list)
    attack_techniques: list[AttackTechniqueRef] = Field(default_factory=list)

    @model_validator(mode="after")
    def _require_citations(self) -> Finding:
        if not self.citations:
            raise ValueError("Finding must include at least one citation")
        return self
