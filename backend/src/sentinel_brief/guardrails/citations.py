"""Citation verifier — fail closed on invented or unresolved refs (T044)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
import re
from typing import Any

from sentinel_brief.models import (
    Citation,
    CitationRefType,
    Incident,
    InvestigationState,
    SourceAlert,
    SourceType,
)

_INLINE_EVENT_RE = re.compile(r"\bEVT-\d+\b")
_INLINE_ALERT_RE = re.compile(r"\bALT-\d+\b")
_INLINE_TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


class CitationVerifyError(ValueError):
    """Raised when assistant citations are missing, invented, or inconsistent."""


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _index_allowed(
    state: InvestigationState,
    incident: Incident,
) -> dict[tuple[str, str], Citation]:
    """Map (ref_type, ref_id) → a canonical Citation drawn from state."""
    index: dict[tuple[str, str], Citation] = {}

    def add(cite: Citation) -> None:
        key = (cite.ref_type.value, cite.ref_id)
        index.setdefault(key, cite)

    for entry in incident.timeline:
        for cite in entry.citations:
            add(cite)
    for finding in incident.findings:
        for cite in finding.citations:
            add(cite)
    for item in incident.blast_radius:
        for cite in item.citations:
            add(cite)

    alerts_by_id = {a.alert_id: a for a in state.all_alerts}
    for aid in incident.alert_ids:
        alert = alerts_by_id.get(aid)
        if alert is None or alert.timestamp is None:
            continue
        add(
            Citation(
                ref_type=CitationRefType.ALERT,
                ref_id=alert.alert_id,
                source_type=None,
                timestamp=_as_utc(alert.timestamp),
                in_context_pad=alert.in_context_pad,
            )
        )
        for eid in alert.related_event_ids:
            key = ("event", eid)
            if key not in index:
                # Placeholder timestamp from alert if event cite not already present.
                add(
                    Citation(
                        ref_type=CitationRefType.EVENT,
                        ref_id=eid,
                        source_type=SourceType.AUTH,
                        timestamp=_as_utc(alert.timestamp),
                        in_context_pad=alert.in_context_pad,
                    )
                )
    return index


def _allowed_techniques(incident: Incident) -> set[str]:
    """Return ATT&CK technique IDs mapped to this incident (plus parent IDs of mapped sub-techniques)."""
    tids: set[str] = set()
    for finding in incident.findings:
        for tech in finding.attack_techniques:
            tid = str(tech.technique_id).strip().upper()
            if not tid:
                continue
            tids.add(tid)
            if "." in tid:
                tids.add(tid.split(".", 1)[0])
    return tids


def verify_message_references(
    *,
    incident: Incident,
    allowed: dict[tuple[str, str], Citation],
    message: str,
) -> None:
    """
    Validate inline EVT-*, ALT-*, and T####(.###) IDs mentioned in message prose.
    Fail closed if the assistant cites an event, alert, or ATT&CK technique not in the active incident.
    """
    if not message:
        return

    for eid in sorted(set(_INLINE_EVENT_RE.findall(message))):
        if ("event", eid) not in allowed:
            raise CitationVerifyError(
                f"Unverified inline event reference {eid} in message is not in the active incident evidence"
            )

    for aid in sorted(set(_INLINE_ALERT_RE.findall(message))):
        if ("alert", aid) not in allowed:
            raise CitationVerifyError(
                f"Unverified inline alert reference {aid} in message is not in the active incident evidence"
            )

    allowed_tids = _allowed_techniques(incident)
    for tid in sorted(set(_INLINE_TECH_RE.findall(message))):
        if tid not in allowed_tids:
            raise CitationVerifyError(
                f"Unverified ATT&CK technique {tid} in message is not mapped to the active incident"
            )


def verify_assistant_citations(
    *,
    state: InvestigationState,
    incident_id: str,
    raw_citations: Sequence[dict[str, Any]] | Sequence[Citation],
    require_non_empty: bool = True,
    message: str | None = None,
) -> list[Citation]:
    """
    Resolve and validate citations (and optional inline message IDs/T-IDs) against the active incident.
    Fail closed: any unknown ref_id or unmapped T-ID raises CitationVerifyError.
    """
    incident = next((i for i in state.incidents if i.incident_id == incident_id), None)
    if incident is None:
        raise CitationVerifyError(f"Unknown incident_id: {incident_id}")

    allowed = _index_allowed(state, incident)
    if message is not None:
        verify_message_references(incident=incident, allowed=allowed, message=message)

    if require_non_empty and not raw_citations:
        # Allow empty only when the answer is explicitly non-factual; callers decide.
        # Default fail-closed for factual narrate path when context has citations available.
        if allowed:
            raise CitationVerifyError(
                "Assistant response included factual investigation context but no citations"
            )

    resolved: list[Citation] = []
    seen: set[tuple[str, str]] = set()
    for item in raw_citations:
        if isinstance(item, Citation):
            ref_type = item.ref_type.value
            ref_id = item.ref_id
        else:
            ref_type = str(item.get("ref_type") or "").strip()
            ref_id = str(item.get("ref_id") or "").strip()
        if not ref_type or not ref_id:
            raise CitationVerifyError("Citation missing ref_type or ref_id")
        key = (ref_type, ref_id)
        if key not in allowed:
            raise CitationVerifyError(
                f"Unverified citation {ref_type}:{ref_id} is not in the active incident evidence"
            )
        if key in seen:
            continue
        seen.add(key)
        resolved.append(allowed[key])
    return resolved
