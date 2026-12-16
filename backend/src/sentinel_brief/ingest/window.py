"""Focus window + context pad → query bounds and in_context_pad labels (FR-005b/c)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sentinel_brief.config import get_settings
from sentinel_brief.ingest.loader import EvidencePack
from sentinel_brief.models import EvidenceEvent, SourceAlert


@dataclass(frozen=True)
class WindowBounds:
    """Resolved focus + effective query window (data-model.md InvestigationState)."""

    window_start: datetime
    window_end: datetime
    context_pad_minutes: int
    query_start: datetime
    query_end: datetime

    @property
    def pad_is_noop(self) -> bool:
        """True when query equals focus (typical for full collection window)."""
        return self.query_start == self.window_start and self.query_end == self.window_end


@dataclass(frozen=True)
class WindowedEvidence:
    """Events/alerts in the query window with pad labels applied."""

    bounds: WindowBounds
    events: list[EvidenceEvent]
    alerts: list[SourceAlert]


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _clamp(value: datetime, lo: datetime, hi: datetime) -> datetime:
    if value < lo:
        return lo
    if value > hi:
        return hi
    return value


def resolve_window_bounds(
    *,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
    context_pad_minutes: int | None = None,
    collection_start: datetime,
    collection_end: datetime,
) -> WindowBounds:
    """
    Resolve focus window and padded query window.

    Defaults focus to full collection range. Pad expands query then clamps
    to collection bounds (full-collection focus ⇒ pad is a no-op).
    """
    coll_start = _as_utc(collection_start)
    coll_end = _as_utc(collection_end)
    if coll_end < coll_start:
        raise ValueError("collection_end must be >= collection_start")

    focus_start = _as_utc(window_start) if window_start is not None else coll_start
    focus_end = _as_utc(window_end) if window_end is not None else coll_end
    if focus_end < focus_start:
        raise ValueError("window_end must be >= window_start")

    # Focus itself must lie within collection bounds
    focus_start = _clamp(focus_start, coll_start, coll_end)
    focus_end = _clamp(focus_end, coll_start, coll_end)
    if focus_end < focus_start:
        raise ValueError("focus window empty after clamping to collection bounds")

    settings = get_settings()
    pad = (
        settings.context_pad_minutes
        if context_pad_minutes is None
        else max(0, int(context_pad_minutes))
    )
    delta = timedelta(minutes=pad)
    query_start = _clamp(focus_start - delta, coll_start, coll_end)
    query_end = _clamp(focus_end + delta, coll_start, coll_end)

    return WindowBounds(
        window_start=focus_start,
        window_end=focus_end,
        context_pad_minutes=pad,
        query_start=query_start,
        query_end=query_end,
    )


def _in_range(ts: datetime, start: datetime, end: datetime) -> bool:
    t = _as_utc(ts)
    return start <= t <= end


def _is_context_pad(ts: datetime, bounds: WindowBounds) -> bool:
    """Outside focus but inside query (Context-pad labeling in data-model.md)."""
    t = _as_utc(ts)
    in_query = bounds.query_start <= t <= bounds.query_end
    in_focus = bounds.window_start <= t <= bounds.window_end
    return in_query and not in_focus


def apply_window(
    pack: EvidencePack,
    *,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
    context_pad_minutes: int | None = None,
) -> WindowedEvidence:
    """
    Filter pack events/alerts to the effective query window and set in_context_pad.
    """
    if pack.collection_window_start is None or pack.collection_window_end is None:
        raise ValueError("Evidence pack missing collection_window_start/end")

    bounds = resolve_window_bounds(
        window_start=window_start,
        window_end=window_end,
        context_pad_minutes=context_pad_minutes,
        collection_start=pack.collection_window_start,
        collection_end=pack.collection_window_end,
    )

    events: list[EvidenceEvent] = []
    for event in pack.events:
        if not _in_range(event.timestamp, bounds.query_start, bounds.query_end):
            continue
        events.append(
            event.model_copy(update={"in_context_pad": _is_context_pad(event.timestamp, bounds)})
        )

    alerts: list[SourceAlert] = []
    for alert in pack.alerts:
        if alert.timestamp is None:
            continue
        if not _in_range(alert.timestamp, bounds.query_start, bounds.query_end):
            continue
        alerts.append(
            alert.model_copy(
                update={"in_context_pad": _is_context_pad(alert.timestamp, bounds)}
            )
        )

    return WindowedEvidence(bounds=bounds, events=events, alerts=alerts)
