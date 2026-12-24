"""Ingest keeps every pack event; collection times are display-only."""

from __future__ import annotations

from sentinel_brief.correlate.entities import field_text
from sentinel_brief.ingest import (
    display_range,
    load_evidence_pack,
    load_sanitized_pack,
)
from sentinel_brief.packs import load_pack_by_name


def test_load_keeps_every_pack_event() -> None:
    pack = load_evidence_pack()
    assert pack.event_count == 242
    assert len(pack.events) == 242


def test_display_range_uses_collection_window_without_filtering() -> None:
    pack = load_pack_by_name()
    start, end = display_range(pack)
    assert pack.collection_window_start is not None
    assert pack.collection_window_end is not None
    assert start == pack.collection_window_start
    assert end == pack.collection_window_end
    assert len(pack.events) == pack.event_count
    timestamps = [event.timestamp for event in pack.events]
    assert min(timestamps) >= start
    assert max(timestamps) <= end


def test_sanitize_keeps_source_fields_and_parse_adds_canonical_utc_sort() -> None:
    sanitized = load_sanitized_pack()
    parsed = load_evidence_pack()
    assert len(sanitized.events) == len(parsed.events) == 242
    assert all(not event.canonical for event in sanitized.events)
    assert all(event.canonical for event in parsed.events)
    timestamps = [event.timestamp for event in parsed.events]
    assert timestamps == sorted(timestamps)
    process = next(event for event in parsed.events if event.event_name == "process_create")
    assert process.raw_fields.get("process_name") or process.raw_fields.get("command_line")
    assert field_text(process, "process.name") or field_text(process, "process.command_line")
    assert process.canonical.get("host.name") or process.raw_fields.get("hostname")
    assert process.canonical_event is not None
    assert process.canonical_event.event_id == process.event_id
