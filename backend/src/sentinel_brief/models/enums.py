"""Shared enums for domain models (data-model.md)."""

from enum import StrEnum


class UserRole(StrEnum):
    """data-model.md UserAccount.role"""

    SOC_ANALYST = "soc_analyst"
    CISO = "ciso"


class SourceType(StrEnum):
    """data-model.md EvidenceEvent.source_type"""

    ENDPOINT = "endpoint"
    AUTH = "auth"
    NETWORK = "network"
    CLOUD_STORAGE = "cloud_storage"


class RetrievalKind(StrEnum):
    """data-model.md EvidenceEvent.retrieval"""

    PRIMARY = "primary"
    ENRICHMENT = "enrichment"


class CitationRefType(StrEnum):
    """data-model.md Citation.ref_type"""

    EVENT = "event"
    ALERT = "alert"


class FindingOrigin(StrEnum):
    """data-model.md Finding.origin"""

    SOURCE_SYSTEM = "source_system"
    INVESTIGATION = "investigation"
    BOTH = "both"


class FindingConfidence(StrEnum):
    """data-model.md Finding.confidence"""

    CONFIRMED = "confirmed"
    LIKELY = "likely"
    POSSIBLE = "possible"


class TechniqueEvidencing(StrEnum):
    """data-model.md Finding.attack_techniques.evidencing"""

    DIRECT = "direct"
    INFERRED = "inferred"


class BlastKind(StrEnum):
    """data-model.md BlastRadiusItem.kind"""

    HOST = "host"
    ACCOUNT = "account"


class EnrichmentOutcome(StrEnum):
    """data-model.md CoverageGap.enrichment_outcome"""

    FILLED = "filled"
    EMPTY = "empty"
    ERROR = "error"
    NOT_RUN = "not_run"


class TimelinePhase(StrEnum):
    """data-model.md TimelineEntry.phase"""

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
    CLEANUP = "cleanup"
    OTHER = "other"
