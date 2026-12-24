"""Discover SIEM JSON packs that become investigations."""

from __future__ import annotations

import json
from collections import Counter
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from sentinel_brief.config import get_settings
from sentinel_brief.ingest import EvidencePack, load_evidence_pack, load_sanitized_pack

# Extra-scope fixtures left on disk, not offered as live investigations.
_EXCLUDED_NAMES = frozenset(
    {
        "siem_enrichment_mock.json",
        "siem_logs_with_scenarios.json",
    }
)

_active_pack_name: ContextVar[str | None] = ContextVar(
    "sentinel_brief_active_pack",
    default=None,
)


@dataclass(frozen=True)
class InvestigationPack:
    pack_name: str
    label: str
    incident_ref: str | None
    collection_window_start: str | None
    collection_window_end: str | None
    path: Path

    def as_api_dict(self) -> dict[str, Any]:
        return {
            "pack_name": self.pack_name,
            "label": self.label,
            "incident_ref": self.incident_ref,
            "collection_window_start": self.collection_window_start,
            "collection_window_end": self.collection_window_end,
        }


def default_pack_path() -> Path:
    settings = get_settings()
    return settings.resolve_path(settings.evidence_pack_path)


def default_pack_name() -> str:
    return default_pack_path().name


def _peek_pack(path: Path) -> InvestigationPack | None:
    if not path.is_file() or path.suffix.lower() != ".json":
        return None
    if path.name in _EXCLUDED_NAMES:
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    events = raw.get("events")
    metadata = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
    if not isinstance(events, list) or not events:
        return None
    start = metadata.get("collection_window_start")
    end = metadata.get("collection_window_end")
    incident_ref_raw = metadata.get("incident_ref")
    incident_ref = str(incident_ref_raw).strip() if incident_ref_raw else None
    return InvestigationPack(
        pack_name=path.name,
        label=incident_ref or path.stem,
        incident_ref=incident_ref,
        collection_window_start=str(start) if start else None,
        collection_window_end=str(end) if end else None,
        path=path.resolve(),
    )


def list_investigation_packs() -> list[InvestigationPack]:
    """Return valid SIEM packs; a later JSON beside the default becomes another investigation."""
    default_path = default_pack_path()
    data_dir = default_path.parent
    candidates: list[Path] = []
    if data_dir.is_dir():
        candidates.extend(sorted(data_dir.glob("*.json")))
    if default_path.resolve() not in {p.resolve() for p in candidates}:
        candidates.append(default_path)

    found: dict[str, InvestigationPack] = {}
    for path in candidates:
        pack = _peek_pack(path)
        if pack is not None:
            found[pack.pack_name] = pack

    packs = list(found.values())
    ref_counts = Counter(p.incident_ref for p in packs if p.incident_ref)
    labeled: list[InvestigationPack] = []
    for pack in packs:
        label = pack.label
        if pack.incident_ref and ref_counts[pack.incident_ref] > 1:
            label = f"{pack.incident_ref} · {pack.pack_name}"
        labeled.append(
            InvestigationPack(
                pack_name=pack.pack_name,
                label=label,
                incident_ref=pack.incident_ref,
                collection_window_start=pack.collection_window_start,
                collection_window_end=pack.collection_window_end,
                path=pack.path,
            )
        )
    labeled.sort(key=lambda p: (p.pack_name != default_pack_name(), p.pack_name))
    return labeled


def resolve_pack_name(pack_name: str | None = None) -> str:
    requested = (pack_name or "").strip() or (_active_pack_name.get() or default_pack_name())
    if Path(requested).name != requested:
        raise ValueError("pack_name must be a file name")
    names = {pack.pack_name for pack in list_investigation_packs()}
    if requested not in names:
        raise ValueError(f"Unknown investigation pack: {requested}")
    return requested


def load_pack_by_name(pack_name: str | None = None) -> EvidencePack:
    name = resolve_pack_name(pack_name)
    for pack in list_investigation_packs():
        if pack.pack_name == name:
            return load_evidence_pack(pack.path)
    raise ValueError(f"Unknown investigation pack: {name}")


def load_sanitized_pack_by_name(pack_name: str | None = None) -> EvidencePack:
    name = resolve_pack_name(pack_name)
    for pack in list_investigation_packs():
        if pack.pack_name == name:
            return load_sanitized_pack(pack.path)
    raise ValueError(f"Unknown investigation pack: {name}")


def current_pack_name() -> str:
    return resolve_pack_name(_active_pack_name.get())


@contextmanager
def use_pack(pack_name: str | None = None) -> Iterator[str]:
    name = resolve_pack_name(pack_name)
    token = _active_pack_name.set(name)
    try:
        yield name
    finally:
        _active_pack_name.reset(token)
