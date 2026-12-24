"""Consolidated Pydantic v2 domain models and enums for Sentinel Brief (data-model.md)."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


# --- Enums --------------------------------------------------------------------


class UserRole(StrEnum):
    SOC_ANALYST = "soc_analyst"
    CISO = "ciso"


class SourceType(StrEnum):
    ENDPOINT = "endpoint"
    AUTH = "auth"
    NETWORK = "network"
    CLOUD_STORAGE = "cloud_storage"


class CitationRefType(StrEnum):
    EVENT = "event"


class FindingOrigin(StrEnum):
    SOURCE_SYSTEM = "source_system"
    INVESTIGATION = "investigation"
    BOTH = "both"


class FindingConfidence(StrEnum):
    CONFIRMED = "confirmed"
    LIKELY = "likely"
    POSSIBLE = "possible"


class TechniqueEvidencing(StrEnum):
    DIRECT = "direct"
    INFERRED = "inferred"


class BlastKind(StrEnum):
    HOST = "host"
    ACCOUNT = "account"


class TimelinePhase(StrEnum):
    """ATT&CK Enterprise tactic names, plus unmapped for non-tactic events."""

    RECONNAISSANCE = "reconnaissance"
    RESOURCE_DEVELOPMENT = "resource_development"
    INITIAL_ACCESS = "initial_access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DEFENSE_EVASION = "defense_evasion"
    CREDENTIAL_ACCESS = "credential_access"
    DISCOVERY = "discovery"
    LATERAL_MOVEMENT = "lateral_movement"
    COLLECTION = "collection"
    EXFILTRATION = "exfiltration"
    COMMAND_AND_CONTROL = "command_and_control"
    IMPACT = "impact"
    UNMAPPED = "unmapped"


class ChatRole(StrEnum):
    USER = "user"
    ASSISTANT = "assistant"


class PanelFocus(StrEnum):
    TIMELINE = "timeline"
    BLAST_RADIUS = "blast_radius"
    ATTACK = "attack"
    GAPS = "gaps"


# --- Auth / Users -------------------------------------------------------------


class UserAccount(BaseModel):
    """Seeded login identity. password_hash must never be returned by API."""

    model_config = ConfigDict(extra="forbid")

    user_id: str = Field(..., min_length=1)
    username: str = Field(..., min_length=1)
    password_hash: str = Field(..., min_length=1)
    display_name: str = Field(..., min_length=1)
    role: UserRole


class UserPublic(BaseModel):
    """API-safe user profile (no password_hash)."""

    model_config = ConfigDict(extra="forbid")

    user_id: str
    username: str
    display_name: str
    role: UserRole

    @classmethod
    def from_account(cls, account: UserAccount) -> UserPublic:
        return cls(
            user_id=account.user_id,
            username=account.username,
            display_name=account.display_name,
            role=account.role,
        )


# --- Evidence & Citations -----------------------------------------------------


class Citation(BaseModel):
    """Reference to an evidence event."""

    model_config = ConfigDict(extra="forbid")

    ref_type: CitationRefType
    ref_id: str = Field(..., min_length=1)
    source_type: SourceType | None = None
    timestamp: datetime


class CanonicalEvent(BaseModel):
    """OCSF/ECS CanonicalEvent view used after parse. Original pack fields stay on EvidenceEvent."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(..., min_length=1)
    time: datetime
    source_type: SourceType
    event_name: str = Field(..., min_length=1)
    actor_user: str | None = None
    host_name: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    process_name: str | None = None
    command_line: str | None = None
    fields: dict[str, Any] = Field(default_factory=dict)


class EvidenceEvent(BaseModel):
    """Normalized SIEM event after `note` stripped."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(..., min_length=1)
    source_type: SourceType
    timestamp: datetime
    event_name: str = Field(..., min_length=1)
    raw_fields: dict[str, Any] = Field(default_factory=dict)
    canonical: dict[str, Any] = Field(default_factory=dict)
    canonical_event: CanonicalEvent | None = None

    @field_validator("raw_fields", "canonical")
    @classmethod
    def reject_note(cls, value: dict[str, Any]) -> dict[str, Any]:
        if "note" in value:
            raise ValueError("raw_fields must not contain note (FR-004)")
        return value


# --- Investigation Surfaces ---------------------------------------------------


class TimelineEntry(BaseModel):
    """Cited chronological step for an incident."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(..., min_length=1)
    order: int = Field(..., ge=0)
    phase: TimelinePhase
    summary: str = Field(..., min_length=1)
    executive_summary: str = ""
    citations: list[Citation] = Field(..., min_length=1)

    @field_validator("citations")
    @classmethod
    def require_citations(cls, value: list[Citation]) -> list[Citation]:
        if not value:
            raise ValueError("TimelineEntry.citations must contain >=1 citation")
        return value


class AttackTechniqueRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    technique_id: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1)
    evidencing: TechniqueEvidencing


class Finding(BaseModel):
    """Investigation finding with origin + citations."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(..., min_length=1)
    incident_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    summary: str = ""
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


class CoverageGap(BaseModel):
    """Explicit coverage limit that may constrain confidence."""

    model_config = ConfigDict(extra="forbid")

    gap_id: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    limits_confidence_for: list[str] = Field(default_factory=list)


class Incident(BaseModel):
    """Correlated case within a build; chat/panels scope to one active incident."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    severity_rank: int
    is_default_candidate: bool = False
    summary: str = ""
    timeline: list[TimelineEntry] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    blast_radius: list[BlastRadiusItem] = Field(default_factory=list)
    gaps: list[CoverageGap] = Field(default_factory=list)


class InvestigationState(BaseModel):
    """Cached build for one SIEM pack. window_* is display-only."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: str = Field(..., min_length=1)
    window_start: datetime
    window_end: datetime
    evidence_hash: str = Field(..., min_length=1)
    built_at: datetime
    incidents: list[Incident] = Field(default_factory=list)
    active_incident_id: str | None = None
    attack_catalogue_version: str = Field(..., min_length=1)
    pack_sha256: str = Field(..., min_length=1)
    pack_name: str = Field(..., min_length=1)

    @model_validator(mode="after")
    def _validate_window_and_active(self) -> InvestigationState:
        if self.window_end < self.window_start:
            raise ValueError("window_end must be >= window_start")
        if self.incidents:
            ids = {i.incident_id for i in self.incidents}
            if self.active_incident_id is None:
                raise ValueError("active_incident_id is required when incidents is non-empty")
            if self.active_incident_id not in ids:
                raise ValueError("active_incident_id must reference an incident in incidents")
        return self


# --- Chat ---------------------------------------------------------------------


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
