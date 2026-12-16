"""Coverage gap detection (T037 / FR-007). Enrichment wiring lands in US6."""

from __future__ import annotations

from collections.abc import Sequence

from sentinel_brief.models import (
    CoverageGap,
    EnrichmentOutcome,
    EvidenceEvent,
    SourceType,
    TimelineEntry,
    TimelinePhase,
)


def detect_coverage_gaps(
    *,
    incident_id: str,
    events: Sequence[EvidenceEvent],
    timeline: Sequence[TimelineEntry],
) -> list[CoverageGap]:
    """
    Flag missing channels / weak exfil confirmation for the incident slice.
    Does not invent evidence; enrichment_outcome stays not_run until US6.
    """
    _ = incident_id
    gaps: list[CoverageGap] = []
    source_types = {e.source_type for e in events}
    event_names = {e.event_name for e in events}
    phases = {e.phase for e in timeline}

    if SourceType.ENDPOINT not in source_types and events:
        gaps.append(
            CoverageGap(
                gap_id="GAP-NO-ENDPOINT",
                description=(
                    "No endpoint telemetry in this incident slice; process-level "
                    "behaviours may be under-represented."
                ),
                limits_confidence_for=["execution", "credential_access"],
                enrichment_attempted=False,
                enrichment_outcome=EnrichmentOutcome.NOT_RUN,
            )
        )

    # Pack has no email channel — always note when we have any activity.
    if events:
        gaps.append(
            CoverageGap(
                gap_id="GAP-NO-EMAIL",
                description=(
                    "No email channel in the evidence pack; phishing or mail-based "
                    "initial access cannot be confirmed or ruled out."
                ),
                limits_confidence_for=["initial_access"],
                enrichment_attempted=False,
                enrichment_outcome=EnrichmentOutcome.NOT_RUN,
            )
        )

    has_exfil_phase = TimelinePhase.EXFILTRATION in phases
    has_upload = "file_upload" in event_names
    has_egress_net = any(
        e.event_name == "network_connection"
        and e.raw_fields.get("dst_port") not in {22, 23, 3389, 445, 135, 139, "22", "3389", "445"}
        for e in events
    )
    if has_exfil_phase and has_upload and not has_egress_net:
        gaps.append(
            CoverageGap(
                gap_id="GAP-EXFIL-EGRESS",
                description=(
                    "Cloud/file upload suggests possible exfiltration, but network "
                    "egress to an external destination is not clearly evidenced."
                ),
                limits_confidence_for=["exfiltration"],
                enrichment_attempted=False,
                enrichment_outcome=EnrichmentOutcome.NOT_RUN,
            )
        )

    if TimelinePhase.COMMAND_AND_CONTROL in phases and SourceType.NETWORK not in source_types:
        gaps.append(
            CoverageGap(
                gap_id="GAP-C2-NETWORK",
                description=(
                    "Command-and-control phase inferred without network source_type "
                    "events in this slice."
                ),
                limits_confidence_for=["command_and_control"],
                enrichment_attempted=False,
                enrichment_outcome=EnrichmentOutcome.NOT_RUN,
            )
        )

    return gaps
