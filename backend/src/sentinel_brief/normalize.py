"""Map heterogeneous SIEM fields onto an ECS-inspired canonical schema."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from sentinel_brief.config import get_settings
from sentinel_brief.models import CanonicalEvent, EvidenceEvent

_BACKEND_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_SCHEMA = _BACKEND_ROOT.parent / "data" / "schema" / "canonical_fields.json"


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


@lru_cache
def canonical_field_map() -> dict[str, tuple[str, ...]]:
    settings = get_settings()
    configured = getattr(settings, "canonical_schema_path", "") or ""
    path = settings.resolve_path(configured) if configured else _DEFAULT_SCHEMA
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    fields = dict(data.get("fields") or {})
    return {
        str(canon): tuple(str(alias) for alias in (aliases or []))
        for canon, aliases in fields.items()
    }


def reset_canonical_schema_cache() -> None:
    canonical_field_map.cache_clear()


def _lookup(raw_fields: dict[str, Any], key: str) -> Any:
    if key in raw_fields and raw_fields[key] not in (None, ""):
        return raw_fields[key]
    current: Any = raw_fields
    parts = key.split(".")
    if len(parts) > 1:
        for part in parts:
            if not isinstance(current, dict) or part not in current:
                current = None
                break
            current = current[part]
        if current not in (None, ""):
            return current
    lowered = {str(k).lower(): v for k, v in raw_fields.items()}
    return lowered.get(key.lower())


def build_canonical(raw_fields: dict[str, Any]) -> dict[str, Any]:
    """Return canonical ECS-like fields derived from source-specific names."""
    out: dict[str, Any] = {}
    for canon, aliases in canonical_field_map().items():
        for alias in (canon, *aliases):
            value = _lookup(raw_fields, alias)
            if value not in (None, ""):
                out[canon] = value
                break
    return out


def build_canonical_event(event: EvidenceEvent, canonical: dict[str, Any]) -> CanonicalEvent:
    """Project an evidence event onto the OCSF/ECS CanonicalEvent schema."""
    return CanonicalEvent(
        event_id=event.event_id,
        time=_as_utc(event.timestamp),
        source_type=event.source_type,
        event_name=event.event_name,
        actor_user=str(canonical["user.name"]) if canonical.get("user.name") else None,
        host_name=str(canonical["host.name"]) if canonical.get("host.name") else None,
        source_ip=str(canonical["source.ip"]) if canonical.get("source.ip") else None,
        destination_ip=(
            str(canonical["destination.ip"]) if canonical.get("destination.ip") else None
        ),
        process_name=str(canonical["process.name"]) if canonical.get("process.name") else None,
        command_line=(
            str(canonical["process.command_line"])
            if canonical.get("process.command_line")
            else None
        ),
        fields=dict(canonical),
    )


def canonicalize_event(event: EvidenceEvent) -> EvidenceEvent:
    """Attach canonical fields and force UTC timestamps. Original raw_fields stay."""
    canonical = dict(event.canonical or {})
    canonical.update(build_canonical(event.raw_fields))
    stamped = event.model_copy(
        update={
            "timestamp": _as_utc(event.timestamp),
            "canonical": canonical,
        }
    )
    return stamped.model_copy(update={"canonical_event": build_canonical_event(stamped, canonical)})


def canonicalize_events(events: list[EvidenceEvent]) -> list[EvidenceEvent]:
    normalized = [canonicalize_event(event) for event in events]
    return sorted(normalized, key=lambda event: (_as_utc(event.timestamp), event.event_id))
