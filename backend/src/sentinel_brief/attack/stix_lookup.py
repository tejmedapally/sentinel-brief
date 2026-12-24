"""Local STIX lookup via mitreattack-python. Live path never downloads MITRE."""

from __future__ import annotations

import json
import uuid
from functools import lru_cache
from pathlib import Path
from typing import Any

from langsmith import traceable
from mitreattack.stix20 import MitreAttackData

from sentinel_brief.attack.catalogue import get_attack_catalogue
from sentinel_brief.config import get_settings


def _mini_stix_bundle() -> dict[str, Any]:
    catalogue = get_attack_catalogue()
    objects = []
    for tid in catalogue.all_ids():
        rec = catalogue.get(tid)
        if rec is None:
            continue
        objects.append(
            {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_URL, rec.technique_id)}",
                "created": "2020-01-01T00:00:00.000Z",
                "modified": "2020-01-01T00:00:00.000Z",
                "name": rec.name,
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": rec.technique_id}
                ],
                "kill_chain_phases": [
                    {"kill_chain_name": "mitre-attack", "phase_name": tactic}
                    for tactic in rec.tactics
                ],
            }
        )
    return {
        "type": "bundle",
        "id": "bundle--sentinel-brief-local-attack",
        "objects": objects,
    }


@lru_cache
def get_mitre_attack_data() -> MitreAttackData:
    settings = get_settings()
    root = settings.resolve_path(settings.attack_catalogue_path)
    stix_path = root / "enterprise-attack.json"
    if stix_path.is_file():
        return MitreAttackData(str(stix_path))
    cache = Path(root) / ".generated-attack-stix.json"
    cache.write_text(json.dumps(_mini_stix_bundle()), encoding="utf-8")
    return MitreAttackData(str(cache))


def reset_stix_cache() -> None:
    get_mitre_attack_data.cache_clear()


@traceable(name="lookup_stix_technique", run_type="tool")
def lookup_stix_technique(technique_id: str) -> dict[str, Any] | None:
    tid = str(technique_id or "").strip().upper()
    if not tid:
        return None
    data = get_mitre_attack_data()
    obj = data.get_object_by_attack_id(tid, "attack-pattern")
    catalogue = get_attack_catalogue()
    rec = catalogue.get(tid)
    if obj is None and rec is None:
        return None
    name = rec.name if rec is not None else str(getattr(obj, "name", tid))
    tactics = list(rec.tactics) if rec is not None else []
    return {
        "technique_id": tid,
        "name": name,
        "tactics": tactics,
        "catalogue_version": catalogue.version,
        "stix": True,
    }
