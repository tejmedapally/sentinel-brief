"""Finding construction from the correlated timeline."""

from __future__ import annotations

from collections.abc import Sequence

from sentinel_brief.models import (
    Finding,
    FindingConfidence,
    FindingOrigin,
    TimelineEntry,
)


def build_findings_for_incident(
    *,
    incident_id: str,
    timeline: Sequence[TimelineEntry],
) -> list[Finding]:
    """Build one investigation finding per timeline phase."""
    findings: list[Finding] = []
    for entry in timeline:
        findings.append(
            Finding(
                finding_id=f"FND-TL-{incident_id}-{entry.order}",
                incident_id=incident_id,
                title=f"{entry.phase.value.replace('_', ' ').title()} activity",
                summary=entry.summary,
                origin=FindingOrigin.INVESTIGATION,
                confidence=FindingConfidence.LIKELY,
                confidence_reason=(
                    "Deterministic timeline correlation from cited SIEM events."
                ),
                citations=list(entry.citations),
            )
        )
    return findings
