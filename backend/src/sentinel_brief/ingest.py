"""Evidence ingestion: `note` stripping, pack loading, hashing, and focus/pad windowing."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sentinel_brief.config import get_settings
from sentinel_brief.models import EvidenceEvent, RetrievalKind, SourceAlert, SourceType

_STRIP_KEYS = frozenset({"note"})
_EVENT_CORE = frozenset({"event_id", "source_type", "timestamp", "event_name"})


# --- Note stripping (FR-004) --------------------------------------------------


def strip_notes(value: Any) -> Any:
    """Recursively remove `note` keys without mutating the input."""
    if isinstance(value, dict):
        return {k: strip_notes(v) for k, v in value.items() if k not in _STRIP_KEYS}
    if isinstance(value, list):
        return [strip_notes(item) for item in value]
    return value


def assert_no_notes(value: Any, *, path: str = "$") -> None:
    """Raise ValueError if any `note` key remains."""
    if isinstance(value, dict):
        if "note" in value:
            raise ValueError(f"note field present at {path}")
        for k, v in value.items():
            assert_no_notes(v, path=f"{path}.{k}")
    elif isinstance(value, list):
        for i, item in enumerate(value):
            assert_no_notes(item, path=f"{path}[{i}]")


# --- Evidence pack loading ----------------------------------------------------


@dataclass(frozen=True)
class EvidencePack:
    """In-memory evidence after ingest (source files untouched)."""

    path: Path
    file_sha256: str
    evidence_hash: str
    metadata: dict[str, Any]
    collection_window_start: datetime | None
    collection_window_end: datetime | None
    events: list[EvidenceEvent] = field(default_factory=list)
    alerts: list[SourceAlert] = field(default_factory=list)

    @property
    def event_count(self) -> int:
        return len(self.events)

    @property
    def alert_count(self) -> int:
        return len(self.alerts)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_dt(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _normalize_event(raw: dict[str, Any], *, retrieval: RetrievalKind) -> EvidenceEvent:
    raw_fields = {k: v for k, v in raw.items() if k not in _EVENT_CORE}
    return EvidenceEvent(
        event_id=str(raw["event_id"]),
        source_type=SourceType(str(raw["source_type"])),
        timestamp=_parse_dt(raw["timestamp"]),  # type: ignore[arg-type]
        event_name=str(raw["event_name"]),
        raw_fields=raw_fields,
        retrieval=retrieval,
    )


def _normalize_alert(raw: dict[str, Any]) -> SourceAlert:
    name = raw.get("name") or raw.get("alert_name") or raw.get("alert_id")
    return SourceAlert(
        alert_id=str(raw["alert_id"]),
        scenario_id=(str(raw["scenario_id"]) if raw.get("scenario_id") else None),
        name=str(name),
        severity=str(raw.get("severity") or "unknown"),
        timestamp=_parse_dt(raw.get("timestamp")),
        related_event_ids=[str(x) for x in (raw.get("related_event_ids") or [])],
        source_system=str(raw.get("source_system") or ""),
    )


def load_evidence_pack(
    path: Path | str | None = None,
    *,
    retrieval: RetrievalKind = RetrievalKind.PRIMARY,
) -> EvidencePack:
    """Read a SIEM JSON pack from disk, strip notes, hash, and normalize models."""
    settings = get_settings()
    pack_path = Path(path) if path is not None else settings.resolve_path(settings.evidence_pack_path)
    if not pack_path.is_file():
        raise FileNotFoundError(f"Evidence pack not found: {pack_path}")

    raw_bytes = pack_path.read_bytes()
    parsed = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("Evidence pack root must be a JSON object")

    cleaned = strip_notes(parsed)
    assert_no_notes(cleaned)

    canonical = json.dumps(cleaned, sort_keys=True, separators=(",", ":"), default=str)
    metadata = dict(cleaned.get("metadata") or {})
    events_raw = cleaned.get("events") or []
    alerts_raw = cleaned.get("alerts") or []
    if not isinstance(events_raw, list) or not isinstance(alerts_raw, list):
        raise ValueError("events and alerts must be JSON arrays")

    return EvidencePack(
        path=pack_path.resolve(),
        file_sha256=_sha256_bytes(raw_bytes),
        evidence_hash=_sha256_bytes(canonical.encode("utf-8")),
        metadata=metadata,
        collection_window_start=_parse_dt(metadata.get("collection_window_start")),
        collection_window_end=_parse_dt(metadata.get("collection_window_end")),
        events=[_normalize_event(e, retrieval=retrieval) for e in events_raw if isinstance(e, dict)],
        alerts=[_normalize_alert(a) for a in alerts_raw if isinstance(a, dict)],
    )


def load_default_pack() -> EvidencePack:
    return load_evidence_pack()


# --- Focus window + context pad (FR-005b/c) -----------------------------------


@dataclass(frozen=True)
class WindowBounds:
    window_start: datetime
    window_end: datetime
    context_pad_minutes: int
    query_start: datetime
    query_end: datetime

    @property
    def pad_is_noop(self) -> bool:
        return self.query_start == self.window_start and self.query_end == self.window_end


@dataclass(frozen=True)
class WindowedEvidence:
    bounds: WindowBounds
    events: list[EvidenceEvent]
    alerts: list[SourceAlert]


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _clamp(value: datetime, lo: datetime, hi: datetime) -> datetime:
    return max(lo, min(value, hi))


def resolve_window_bounds(
    *,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
    context_pad_minutes: int | None = None,
    collection_start: datetime,
    collection_end: datetime,
) -> WindowBounds:
    coll_start = _as_utc(collection_start)
    coll_end = _as_utc(collection_end)
    if coll_end < coll_start:
        raise ValueError("collection_end must be >= collection_start")

    focus_start = _as_utc(window_start) if window_start is not None else coll_start
    focus_end = _as_utc(window_end) if window_end is not None else coll_end
    if focus_end < focus_start:
        raise ValueError("window_end must be >= window_start")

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
    return WindowBounds(
        window_start=focus_start,
        window_end=focus_end,
        context_pad_minutes=pad,
        query_start=_clamp(focus_start - delta, coll_start, coll_end),
        query_end=_clamp(focus_end + delta, coll_start, coll_end),
    )


def apply_window(
    pack: EvidencePack,
    *,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
    context_pad_minutes: int | None = None,
) -> WindowedEvidence:
    """Filter pack events/alerts to the effective query window and set `in_context_pad`."""
    if pack.collection_window_start is None or pack.collection_window_end is None:
        raise ValueError("Evidence pack missing collection_window_start/end")

    bounds = resolve_window_bounds(
        window_start=window_start,
        window_end=window_end,
        context_pad_minutes=context_pad_minutes,
        collection_start=pack.collection_window_start,
        collection_end=pack.collection_window_end,
    )

    def _in_query(ts: datetime) -> bool:
        t = _as_utc(ts)
        return bounds.query_start <= t <= bounds.query_end

    def _is_pad(ts: datetime) -> bool:
        t = _as_utc(ts)
        return _in_query(t) and not (bounds.window_start <= t <= bounds.window_end)

    events = [
        e.model_copy(update={"in_context_pad": _is_pad(e.timestamp)})
        for e in pack.events
        if _in_query(e.timestamp)
    ]
    alerts = [
        a.model_copy(update={"in_context_pad": _is_pad(a.timestamp)})
        for a in pack.alerts
        if a.timestamp is not None and _in_query(a.timestamp)
    ]
    return WindowedEvidence(bounds=bounds, events=events, alerts=alerts)
