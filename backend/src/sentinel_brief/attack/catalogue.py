"""ATT&CK technique index shared by both phases. No per-request MITRE download."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from sentinel_brief.config import get_settings

INDEX_NAME = "attack_index.json"


@dataclass(frozen=True)
class TechniqueRecord:
    technique_id: str
    name: str
    tactics: tuple[str, ...]
    description: str = ""
    url: str = ""


class AttackCatalogue:
    """In-memory technique lookup over the slim local index."""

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
        return self._techniques.get(str(technique_id or "").strip().upper())

    def name_for(self, technique_id: str, *, fallback: str | None = None) -> str:
        rec = self.get(technique_id)
        if rec is not None:
            return rec.name
        return fallback or technique_id

    def all_ids(self) -> list[str]:
        return sorted(self._techniques)


def _load_index(root: Path) -> AttackCatalogue:
    path = root / INDEX_NAME
    if not path.is_file():
        raise FileNotFoundError(
            f"ATT&CK index not found: {path}. Build it with scripts/refresh_attack.py"
        )
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    techniques = {
        row["technique_id"]: TechniqueRecord(
            technique_id=row["technique_id"],
            name=row["name"],
            tactics=tuple(row["tactics"]),
            description=row.get("description") or "",
            url=row.get("url") or "",
        )
        for row in data["techniques"]
    }
    return AttackCatalogue(techniques=techniques, version=str(data["version"]), root=root)


@lru_cache
def get_attack_catalogue() -> AttackCatalogue:
    settings = get_settings()
    return _load_index(settings.resolve_path(settings.attack_catalogue_path))


def reset_attack_catalogue_cache() -> None:
    get_attack_catalogue.cache_clear()
