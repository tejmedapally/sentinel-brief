"""Evidence ingestion: `note` stripping, pack loading, and hashing."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sentinel_brief.config import get_settings
from sentinel_brief.models import EvidenceEvent, SourceType
from sentinel_brief.normalize import canonicalize_events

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

    @property
    def event_count(self) -> int:
        return len(self.events)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_dt(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _normalize_event(raw: dict[str, Any]) -> EvidenceEvent:
    raw_fields = {k: v for k, v in raw.items() if k not in _EVENT_CORE}
    return EvidenceEvent(
        event_id=str(raw["event_id"]),
        source_type=SourceType(str(raw["source_type"])),
        timestamp=_parse_dt(raw["timestamp"]),  # type: ignore[arg-type]
        event_name=str(raw["event_name"]),
        raw_fields=raw_fields,
    )


def _load_pack(path: Path | str | None, *, normalize: bool) -> EvidencePack:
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
    if not isinstance(events_raw, list):
        raise ValueError("events must be a JSON array")

    events = [_normalize_event(e) for e in events_raw if isinstance(e, dict)]
    if normalize:
        events = canonicalize_events(events)

    return EvidencePack(
        path=pack_path.resolve(),
        file_sha256=_sha256_bytes(raw_bytes),
        evidence_hash=_sha256_bytes(canonical.encode("utf-8")),
        metadata=metadata,
        collection_window_start=_parse_dt(metadata.get("collection_window_start")),
        collection_window_end=_parse_dt(metadata.get("collection_window_end")),
        events=events,
    )


def load_sanitized_pack(path: Path | str | None = None) -> EvidencePack:
    """Read a SIEM JSON pack, strip notes, hash, and keep original field names."""
    return _load_pack(path, normalize=False)


def normalize_pack(pack: EvidencePack) -> EvidencePack:
    """Apply the canonical schema, UTC timestamps, and chronological sort."""
    return replace(pack, events=canonicalize_events(list(pack.events)))


def load_evidence_pack(path: Path | str | None = None) -> EvidencePack:
    """Read a SIEM JSON pack from disk, strip notes, hash, and normalize models."""
    return normalize_pack(load_sanitized_pack(path))


def load_default_pack() -> EvidencePack:
    return load_evidence_pack()


def display_range(pack: EvidencePack) -> tuple[datetime, datetime]:
    """Start/end shown in the UI. Prefer pack metadata; otherwise use event times."""
    if pack.collection_window_start is not None and pack.collection_window_end is not None:
        start = _as_utc(pack.collection_window_start)
        end = _as_utc(pack.collection_window_end)
        if end < start:
            raise ValueError("collection_window_end must be >= collection_window_start")
        return start, end
    if pack.events:
        times = [_as_utc(event.timestamp) for event in pack.events]
        return min(times), max(times)
    now = datetime.now(UTC)
    return now, now
