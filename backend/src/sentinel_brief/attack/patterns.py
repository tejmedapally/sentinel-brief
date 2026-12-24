"""Map vendor event names onto the telemetry capabilities the rules expect."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache

from sentinel_brief.config import get_settings
from sentinel_brief.correlate.entities import field_text
from sentinel_brief.models import EvidenceEvent


@dataclass(frozen=True)
class EventAliases:
    version: str
    event_aliases: dict[str, frozenset[str]]


@lru_cache
def get_event_aliases() -> EventAliases:
    settings = get_settings()
    path = settings.resolve_path(settings.detections_path) / "event_aliases.json"
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    aliases: dict[str, frozenset[str]] = {}
    for capability, row in data["event_aliases"].items():
        missing = [source for source in row["sources"] if source not in data["sources"]]
        if missing:
            raise ValueError(f"event alias {capability} cites unknown sources {missing}")
        aliases[capability] = frozenset(_norm_name(value) for value in row["values"])
    return EventAliases(version=str(data["version"]), event_aliases=aliases)


def reset_event_aliases_cache() -> None:
    get_event_aliases.cache_clear()


def _norm_name(value: str) -> str:
    return value.strip().lower().replace("-", "_")


def event_capability(event: EvidenceEvent) -> str | None:
    """Map an event to a telemetry capability using aliases, then fields."""
    name = _norm_name(event.event_name)
    for capability, aliases in get_event_aliases().event_aliases.items():
        if name in aliases:
            return capability

    if field_text(event, "target_process"):
        return "process_access"
    if field_text(event, "service_name") or field_text(event, "service_path"):
        return "service_create" if "delete" not in name else "service_delete"
    if field_text(event, "dst_ip") or field_text(event, "dst_port"):
        return "network_flow"
    if field_text(event, "bucket") or field_text(event, "bucket_owner"):
        if "share" in name:
            return "cloud_share"
        if "download" in name or "view" in name or "get" in name:
            return "cloud_download"
        return "cloud_upload"
    if field_text(event, "logon_type") or field_text(event, "result"):
        if "fail" in name:
            return "auth_failure"
        if "logoff" in name or "logout" in name:
            return "auth_logoff"
        return "auth_success"
    if (
        field_text(event, "process_name")
        or field_text(event, "command_line")
        or field_text(event, "parent_process")
    ):
        return "process_start"
    if field_text(event, "file_path") or field_text(event, "file_name"):
        return "file_delete" if "delete" in name else "file_create"
    return None
