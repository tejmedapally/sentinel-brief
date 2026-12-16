"""Bundled ATT&CK catalogue API (T034). No per-request MITRE download."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from sentinel_brief.config import get_settings


@dataclass(frozen=True)
class TechniqueRecord:
    technique_id: str
    name: str
    tactics: tuple[str, ...]


class AttackCatalogue:
    """In-memory technique id → name lookup over bundled JSON."""

    def __init__(
        self,
        *,
        techniques: dict[str, TechniqueRecord],
        version: str,
        root: Path,
    ) -> None:
        self._techniques = techniques
        self.version = version
        self.root = root

    def get(self, technique_id: str) -> TechniqueRecord | None:
        return self._techniques.get(technique_id)

    def name_for(self, technique_id: str, *, fallback: str | None = None) -> str:
        rec = self.get(technique_id)
        if rec is not None:
            return rec.name
        return fallback or technique_id

    def all_ids(self) -> list[str]:
        return sorted(self._techniques)


def _read_json(path: Path) -> Any:
    # utf-8-sig tolerates BOM from some Windows editors.
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _load_version(path: Path) -> str:
    if not path.is_file():
        return "unknown"
    try:
        data = _read_json(path)
        return str(data.get("version") or "unknown")
    except (OSError, json.JSONDecodeError, TypeError):
        return "unknown"


def _load_techniques(path: Path) -> dict[str, TechniqueRecord]:
    if not path.is_file():
        return {}
    data = _read_json(path)
    rows: list[dict[str, Any]]
    if isinstance(data, dict) and "techniques" in data:
        rows = list(data["techniques"] or [])
    elif isinstance(data, list):
        rows = data
    else:
        raise ValueError("techniques.json must be a list or {techniques: [...]}")

    out: dict[str, TechniqueRecord] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        tid = str(row.get("technique_id") or "").strip()
        name = str(row.get("name") or "").strip()
        if not tid or not name:
            continue
        tactics = tuple(str(t) for t in (row.get("tactics") or []))
        out[tid] = TechniqueRecord(technique_id=tid, name=name, tactics=tactics)
    return out


@lru_cache
def get_attack_catalogue() -> AttackCatalogue:
    settings = get_settings()
    root = settings.resolve_path(settings.attack_catalogue_path)
    version = _load_version(root / "version.json")
    techniques = _load_techniques(root / "techniques.json")
    return AttackCatalogue(techniques=techniques, version=version, root=root)


def reset_attack_catalogue_cache() -> None:
    get_attack_catalogue.cache_clear()
