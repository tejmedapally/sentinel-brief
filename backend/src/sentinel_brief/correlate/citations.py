"""Citation resolve helper — lookup an event by Citation refs."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sentinel_brief.ingest import EvidencePack
from sentinel_brief.models import Citation, CitationRefType, EvidenceEvent
from sentinel_brief.packs import load_pack_by_name


@dataclass(frozen=True)
class ResolvedCitation:
    citation: Citation
    event: EvidenceEvent | None = None

    @property
    def found(self) -> bool:
        return self.event is not None


def resolve_citation(
    citation: Citation,
    *,
    pack: EvidencePack | None = None,
    events: list[EvidenceEvent] | None = None,
) -> ResolvedCitation:
    """
    Resolve a Citation to the underlying EvidenceEvent.

    Uses pack (default load) or an explicit event list. Never invents IDs.
    """
    event_list = events
    if event_list is None:
        evidence = pack or load_pack_by_name()
        event_list = evidence.events

    if citation.ref_type == CitationRefType.EVENT:
        for event in event_list:
            if event.event_id == citation.ref_id:
                return ResolvedCitation(citation=citation, event=event)
        return ResolvedCitation(citation=citation)

    return ResolvedCitation(citation=citation)


def resolved_to_dict(resolved: ResolvedCitation) -> dict[str, Any]:
    """JSON-friendly shape for API/UI drill-down."""
    out: dict[str, Any] = {
        "found": resolved.found,
        "citation": resolved.citation.model_dump(mode="json"),
        "event": None,
    }
    if resolved.event is not None:
        out["event"] = resolved.event.model_dump(mode="json")
    return out
