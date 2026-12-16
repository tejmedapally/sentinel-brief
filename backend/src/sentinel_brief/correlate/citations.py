"""Citation resolve helper (T024) — lookup event/alert by Citation refs."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sentinel_brief.ingest.loader import EvidencePack, load_default_pack
from sentinel_brief.models import Citation, CitationRefType, EvidenceEvent, SourceAlert


@dataclass(frozen=True)
class ResolvedCitation:
    citation: Citation
    event: EvidenceEvent | None = None
    alert: SourceAlert | None = None

    @property
    def found(self) -> bool:
        return self.event is not None or self.alert is not None


def resolve_citation(
    citation: Citation,
    *,
    pack: EvidencePack | None = None,
    events: list[EvidenceEvent] | None = None,
    alerts: list[SourceAlert] | None = None,
) -> ResolvedCitation:
    """
    Resolve a Citation to the underlying EvidenceEvent or SourceAlert.

    Uses pack (default load) or explicit event/alert lists. Never invents IDs.
    """
    event_list = events
    alert_list = alerts
    if event_list is None or alert_list is None:
        evidence = pack or load_default_pack()
        if event_list is None:
            event_list = evidence.events
        if alert_list is None:
            alert_list = evidence.alerts

    if citation.ref_type == CitationRefType.EVENT:
        for event in event_list:
            if event.event_id == citation.ref_id:
                return ResolvedCitation(citation=citation, event=event)
        return ResolvedCitation(citation=citation)

    if citation.ref_type == CitationRefType.ALERT:
        for alert in alert_list:
            if alert.alert_id == citation.ref_id:
                return ResolvedCitation(citation=citation, alert=alert)
        return ResolvedCitation(citation=citation)

    return ResolvedCitation(citation=citation)


def resolved_to_dict(resolved: ResolvedCitation) -> dict[str, Any]:
    """JSON-friendly shape for API/UI drill-down."""
    out: dict[str, Any] = {
        "found": resolved.found,
        "citation": resolved.citation.model_dump(mode="json"),
        "event": None,
        "alert": None,
    }
    if resolved.event is not None:
        out["event"] = resolved.event.model_dump(mode="json")
    if resolved.alert is not None:
        out["alert"] = resolved.alert.model_dump(mode="json")
    return out
