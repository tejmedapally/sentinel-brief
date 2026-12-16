"""Auto-enrich coverage gaps during investigation build (T061 / FR-015)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime

from sentinel_brief.mcp_evidence.tools import query_siem_enrichment
from sentinel_brief.models import (
    CoverageGap,
    EnrichmentOutcome,
    EvidenceEvent,
    RetrievalKind,
)
from sentinel_brief.observability.langsmith import (
    investigation_trace_context,
    redact_for_trace,
)


def _hosts_from_events(events: Sequence[EvidenceEvent]) -> list[str]:
    keys = ("host", "hostname", "computer_name", "device_name", "src_host")
    found: list[str] = []
    for event in events:
        for key in keys:
            val = event.raw_fields.get(key)
            if val and str(val).strip():
                h = str(val).strip()
                if h not in found:
                    found.append(h)
    return found[:8]


def enrich_gaps_for_slice(
    *,
    gaps: list[CoverageGap],
    events: Sequence[EvidenceEvent],
    incident_id: str,
    time_start: datetime | None = None,
    time_end: datetime | None = None,
    user_id: str | None = None,
) -> tuple[list[CoverageGap], list[EvidenceEvent], list[str]]:
    """
    Call MCP enrichment for each gap; return updated gaps, new enrichment
    events, and user-safe notice fragments.
    """
    if not gaps:
        return [], [], []

    updated: list[CoverageGap] = []
    new_events: list[EvidenceEvent] = []
    notices: list[str] = []
    hosts = _hosts_from_events(events)
    start_s = time_start.isoformat() if time_start else None
    end_s = time_end.isoformat() if time_end else None

    with investigation_trace_context(
        user_id=user_id,
        incident_id=incident_id,
        tags=["enrichment", "auto"],
        extra={"phase": "auto_enrich"},
    ):
        for gap in gaps:
            reason = (
                f"Auto-enrich during investigation build for {incident_id}: "
                f"{gap.gap_id} — {gap.description[:160]}"
            )
            try:
                result = query_siem_enrichment(
                    reason=reason,
                    gap_id=gap.gap_id,
                    hosts=hosts or None,
                    time_start=start_s,
                    time_end=end_s,
                )
                # Ensure trace payload never carries notes/golden paths
                _ = redact_for_trace(result)
                raw_events = result.get("events") or []
                notice = str(result.get("notice") or "").strip()
                outcome_raw = str(result.get("enrichment_outcome") or "")
                parsed: list[EvidenceEvent] = []
                for raw in raw_events:
                    if not isinstance(raw, dict):
                        continue
                    payload = dict(raw)
                    payload["retrieval"] = RetrievalKind.ENRICHMENT.value
                    parsed.append(EvidenceEvent.model_validate(payload))
                if parsed:
                    outcome = EnrichmentOutcome.FILLED
                elif outcome_raw == "error":
                    outcome = EnrichmentOutcome.ERROR
                else:
                    outcome = EnrichmentOutcome.EMPTY
                new_events.extend(parsed)
                if notice:
                    notices.append(f"{gap.gap_id}: {notice}")
                updated.append(
                    gap.model_copy(
                        update={
                            "enrichment_attempted": True,
                            "enrichment_outcome": outcome,
                        }
                    )
                )
            except Exception as exc:  # noqa: BLE001 — record error, fail soft per gap
                updated.append(
                    gap.model_copy(
                        update={
                            "enrichment_attempted": True,
                            "enrichment_outcome": EnrichmentOutcome.ERROR,
                        }
                    )
                )
                notices.append(f"{gap.gap_id}: enrichment error ({type(exc).__name__})")

    return updated, new_events, notices


def compose_enrichment_notice(fragments: Sequence[str]) -> str | None:
    if not fragments:
        return None
    # Preserve order while dropping duplicate gap lines (e.g. repeated GAP-NO-EMAIL).
    seen: set[str] = set()
    unique: list[str] = []
    for frag in fragments:
        key = frag.strip()
        if not key or key in seen:
            continue
        seen.add(key)
        unique.append(key)
    if not unique:
        return None
    head = (
        "The investigation agent automatically queried the SIEM for missing "
        "details on coverage gaps:"
    )
    return f"{head} {' '.join(unique)}"
