"""Load the versioned detection pattern pack and source provenance."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from sentinel_brief.config import get_settings
from sentinel_brief.correlate.entities import field_text
from sentinel_brief.models import EvidenceEvent


@dataclass(frozen=True)
class SourceRecord:
    source_id: str
    name: str
    url: str
    kind: str


@dataclass(frozen=True)
class RuleRecord:
    rule_id: str
    technique_id: str
    seed: bool
    sources: tuple[str, ...]


@dataclass(frozen=True)
class PatternPack:
    version: str
    sources: dict[str, SourceRecord]
    indicators: dict[str, Any]
    event_aliases: dict[str, frozenset[str]]
    rules: dict[str, RuleRecord]
    thresholds: dict[str, int]
    root: Path

    def values(self, name: str) -> tuple[str, ...]:
        row = self.indicators.get(name) or {}
        raw = row.get("values") if isinstance(row, dict) else None
        if isinstance(raw, dict):
            return tuple(str(k).strip().lower() for k in raw)
        return tuple(str(v).strip().lower() for v in (raw or []))

    def port_techniques(self) -> dict[int, str]:
        row = self.indicators.get("remote_admin_ports") or {}
        raw = row.get("values") if isinstance(row, dict) else {}
        out: dict[int, str] = {}
        if isinstance(raw, dict):
            for port, tid in raw.items():
                try:
                    out[int(port)] = str(tid)
                except (TypeError, ValueError):
                    continue
        return out

    def threshold(self, name: str, default: int) -> int:
        try:
            return int(self.thresholds.get(name, default))
        except (TypeError, ValueError):
            return default

    def rule(self, rule_id: str) -> RuleRecord:
        rec = self.rules.get(rule_id)
        if rec is None:
            raise KeyError(f"detection rule {rule_id!r} is missing from the pattern pack")
        return rec


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _load_pack(root: Path) -> PatternPack:
    path = root / "patterns.json"
    if not path.is_file():
        raise FileNotFoundError(f"detection pattern pack not found: {path}")
    data = _read_json(path)
    sources: dict[str, SourceRecord] = {}
    for source_id, row in dict(data.get("sources") or {}).items():
        if not isinstance(row, dict):
            continue
        sources[str(source_id)] = SourceRecord(
            source_id=str(source_id),
            name=str(row.get("name") or source_id),
            url=str(row.get("url") or ""),
            kind=str(row.get("kind") or ""),
        )

    aliases: dict[str, frozenset[str]] = {}
    for capability, row in dict(data.get("event_aliases") or {}).items():
        values = row.get("values") if isinstance(row, dict) else row
        source_ids = [str(s) for s in (row.get("sources") or [])] if isinstance(row, dict) else []
        missing = [s for s in source_ids if s not in sources]
        if missing:
            raise ValueError(f"event alias {capability} cites unknown sources {missing}")
        aliases[str(capability)] = frozenset(
            str(v).strip().lower().replace("-", "_") for v in (values or [])
        )

    for indicator, row in dict(data.get("indicators") or {}).items():
        source_ids = [str(s) for s in (row.get("sources") or [])] if isinstance(row, dict) else []
        missing = [s for s in source_ids if s not in sources]
        if missing:
            raise ValueError(f"indicator {indicator} cites unknown sources {missing}")

    rules: dict[str, RuleRecord] = {}
    for rule_id, row in dict(data.get("rules") or {}).items():
        if not isinstance(row, dict):
            continue
        source_ids = tuple(str(s) for s in (row.get("sources") or []))
        missing = [s for s in source_ids if s not in sources]
        if missing:
            raise ValueError(f"rule {rule_id} cites unknown sources {missing}")
        rules[str(rule_id)] = RuleRecord(
            rule_id=str(rule_id),
            technique_id=str(row.get("technique_id") or ""),
            seed=bool(row.get("seed")),
            sources=source_ids,
        )

    thresholds = {
        str(k): int(v)
        for k, v in dict(data.get("thresholds") or {}).items()
        if str(v).strip()
    }
    return PatternPack(
        version=str(data.get("version") or "unknown"),
        sources=sources,
        indicators=dict(data.get("indicators") or {}),
        event_aliases=aliases,
        rules=rules,
        thresholds=thresholds,
        root=root,
    )


@lru_cache
def get_pattern_pack() -> PatternPack:
    settings = get_settings()
    root = settings.resolve_path(settings.detections_path)
    return _load_pack(root)


def reset_pattern_pack_cache() -> None:
    get_pattern_pack.cache_clear()


def _norm_name(value: str) -> str:
    return value.strip().lower().replace("-", "_")


def event_capability(event: EvidenceEvent, pack: PatternPack | None = None) -> str | None:
    """Map an event to a telemetry capability using aliases, then fields."""
    cat = pack or get_pattern_pack()
    name = _norm_name(event.event_name)
    for capability, aliases in cat.event_aliases.items():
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
