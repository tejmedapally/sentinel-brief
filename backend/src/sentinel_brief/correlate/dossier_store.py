"""Persist the frozen investigation dossier and CanonicalEvent index."""

from __future__ import annotations

import json
from typing import Any

from sentinel_brief.config import get_settings
from sentinel_brief.ingest import EvidencePack
from sentinel_brief.models import InvestigationState


def persist_investigation_dossier(
    *,
    state: InvestigationState,
    pack: EvidencePack,
    workflow_trace: list[dict[str, Any]],
) -> str:
    settings = get_settings()
    path = settings.resolve_path(settings.dossier_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    canonical_index = {}
    for event in pack.events:
        if event.canonical_event is not None:
            canonical_index[event.event_id] = event.canonical_event.model_dump(mode="json")
        else:
            canonical_index[event.event_id] = dict(event.canonical or {})
    payload = {
        "investigation_dossier": state.model_dump(mode="json"),
        "canonical_events": canonical_index,
        "workflow_trace": workflow_trace,
        "evidence_hash": pack.evidence_hash,
        "pack_sha256": pack.file_sha256,
    }
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return str(path)


def load_persisted_dossier() -> dict[str, Any] | None:
    """Load the frozen dossier artifact written by Phase 1 persist."""
    settings = get_settings()
    path = settings.resolve_path(settings.dossier_path)
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    return payload if isinstance(payload, dict) else None
