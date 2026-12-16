"""SIEM enrichment mock loader + query (T060 / FR-015). Never reads evals/golden."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from sentinel_brief.config import get_settings
from sentinel_brief.ingest.strip import strip_notes
from sentinel_brief.models import EvidenceEvent, RetrievalKind, SourceType


@dataclass(frozen=True)
class EnrichmentFixture:
    gap_id: str
    hosts: tuple[str, ...]
    notice: str
    events: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class EnrichmentMockPack:
    path: Path
    version: str
    fixtures: tuple[EnrichmentFixture, ...] = field(default_factory=tuple)


_EVENT_CORE = frozenset({"event_id", "source_type", "timestamp", "event_name"})


def _normalize_enrichment_event(raw: dict[str, Any]) -> EvidenceEvent:
    from datetime import datetime

    raw_fields = {k: v for k, v in raw.items() if k not in _EVENT_CORE}
    ts = raw.get("timestamp")
    if isinstance(ts, str):
        ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return EvidenceEvent(
        event_id=str(raw["event_id"]),
        source_type=SourceType(str(raw["source_type"])),
        timestamp=ts,  # type: ignore[arg-type]
        event_name=str(raw["event_name"]),
        raw_fields=raw_fields,
        retrieval=RetrievalKind.ENRICHMENT,
    )


@lru_cache
def load_enrichment_mock(path: str | None = None) -> EnrichmentMockPack:
    """Load enrichment fixtures from configured mock JSON (stripped of notes)."""
    settings = get_settings()
    pack_path = (
        Path(path)
        if path is not None
        else settings.resolve_path(settings.evidence_enrichment_path)
    )
    if not pack_path.is_file():
        return EnrichmentMockPack(path=pack_path, version="missing", fixtures=())

    parsed = json.loads(pack_path.read_bytes().decode("utf-8-sig"))
    if not isinstance(parsed, dict):
        raise ValueError("Enrichment mock root must be a JSON object")
    cleaned = strip_notes(parsed)
    fixtures: list[EnrichmentFixture] = []
    for row in cleaned.get("enrichments") or []:
        if not isinstance(row, dict):
            continue
        gap_id = str(row.get("gap_id") or "").strip()
        if not gap_id:
            continue
        hosts = tuple(str(h).strip().lower() for h in (row.get("hosts") or []) if str(h).strip())
        notice = str(
            row.get("notice")
            or "SIEM enrichment completed with no additional details."
        )
        events_raw = row.get("events") or []
        event_dicts = [e for e in events_raw if isinstance(e, dict)]
        fixtures.append(
            EnrichmentFixture(
                gap_id=gap_id,
                hosts=hosts,
                notice=notice,
                events=tuple(event_dicts),
            )
        )
    return EnrichmentMockPack(
        path=pack_path.resolve(),
        version=str(cleaned.get("version") or "0"),
        fixtures=tuple(fixtures),
    )


def reset_enrichment_mock_cache() -> None:
    load_enrichment_mock.cache_clear()


def _hosts_match(fixture_hosts: tuple[str, ...], request_hosts: list[str] | None) -> bool:
    """
    Match rules:
    - Fixture with empty hosts → default for that gap_id (matches any request).
    - Fixture with hosts → only when request hosts overlap (case-insensitive).
    Prefer host-specific fixtures over defaults when selecting.
    """
    if not fixture_hosts:
        return True
    if not request_hosts:
        return False
    wanted = {h.strip().lower() for h in request_hosts if h and str(h).strip()}
    return bool(wanted & set(fixture_hosts))


def select_fixture(
    *,
    gap_id: str | None,
    hosts: list[str] | None = None,
    pack: EnrichmentMockPack | None = None,
) -> EnrichmentFixture | None:
    mock = pack or load_enrichment_mock()
    if not gap_id:
        return None
    gid = str(gap_id).strip()
    candidates = [f for f in mock.fixtures if f.gap_id == gid and _hosts_match(f.hosts, hosts)]
    if not candidates:
        return None
    # Prefer host-scoped fixtures when request included hosts
    scoped = [f for f in candidates if f.hosts]
    if hosts and scoped:
        return scoped[0]
    unscoped = [f for f in candidates if not f.hosts]
    return unscoped[0] if unscoped else candidates[0]


def query_enrichment_events(
    *,
    reason: str,
    gap_id: str | None = None,
    hosts: list[str] | None = None,
    source_types: list[str] | None = None,
    time_start: str | None = None,
    time_end: str | None = None,
) -> dict[str, Any]:
    """
    Resolve mock enrichment for a gap. Returns serialized events with
    retrieval=enrichment plus a user-safe notice.
    """
    if not reason or not str(reason).strip():
        raise ValueError("reason is required")
    if source_types:
        for t in source_types:
            SourceType(str(t).strip().lower())

    fixture = select_fixture(gap_id=gap_id, hosts=hosts)
    if fixture is None:
        gap_bit = f" for gap {gap_id}" if gap_id else ""
        host_bit = f" (hosts: {', '.join(hosts)})" if hosts else ""
        return {
            "events": [],
            "notice": (
                f"No enrichment fixture matched{gap_bit}{host_bit}. "
                "Gaps remain unconfirmed until enrichment data is available."
            ),
            "gap_id": gap_id,
            "enrichment_outcome": "empty",
        }

    events = [_normalize_enrichment_event(dict(e)) for e in fixture.events]
    # Optional filters (time / source_type) — keep simple for mock
    if source_types:
        allowed = {str(t).strip().lower() for t in source_types}
        events = [e for e in events if e.source_type.value in allowed]
    if time_start or time_end:
        from datetime import UTC, datetime

        def _parse(v: str | None) -> datetime | None:
            if not v:
                return None
            dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=UTC)

        start = _parse(time_start)
        end = _parse(time_end)

        def _ok(e: EvidenceEvent) -> bool:
            ts = e.timestamp if e.timestamp.tzinfo else e.timestamp.replace(tzinfo=UTC)
            if start is not None and ts < start:
                return False
            if end is not None and ts > end:
                return False
            return True

        events = [e for e in events if _ok(e)]

    serialized: list[dict[str, Any]] = []
    for event in events:
        data = event.model_dump(mode="json")
        data.pop("note", None)
        if isinstance(data.get("raw_fields"), dict):
            data["raw_fields"].pop("note", None)
        serialized.append(data)

    outcome = "filled" if serialized else "empty"
    notice = fixture.notice
    if outcome == "empty" and fixture.events:
        notice = (
            f"{fixture.notice} (filtered to empty for the requested window/source types)."
        )

    return {
        "events": serialized,
        "notice": notice,
        "gap_id": gap_id,
        "enrichment_outcome": outcome,
    }
