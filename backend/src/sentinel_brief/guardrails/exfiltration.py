"""Reject prose that claims more about exfiltration than the logs support."""

from __future__ import annotations

from sentinel_brief.models import ExfiltrationStatus, Incident

_DISCLAIMERS = (
    "cannot confirm",
    "not confirmed",
    "unconfirmed",
    "no confirmed",
    "not observed",
    "gap",
    "no matching",
)


def exfiltration_is_confirmed(incident: Incident) -> bool:
    """An incident without an assessment falls back to the egress gap."""
    if incident.exfiltration is not None:
        return incident.exfiltration.status == ExfiltrationStatus.CONFIRMED
    return all(gap.gap_id != "GAP-EXFIL-EGRESS" for gap in incident.gaps)


def overclaims_exfiltration(text: str, incident: Incident) -> bool:
    blob = text.lower()
    return (
        "confirm" in blob
        and "exfil" in blob
        and not any(token in blob for token in _DISCLAIMERS)
        and not exfiltration_is_confirmed(incident)
    )
