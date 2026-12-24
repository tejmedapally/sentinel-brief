"""In-memory evidence pack for MCP tools (never reads evals/golden)."""

from __future__ import annotations

from functools import lru_cache

from sentinel_brief.ingest import EvidencePack
from sentinel_brief.packs import current_pack_name, load_pack_by_name


@lru_cache(maxsize=8)
def _load_named_pack(pack_name: str) -> EvidencePack:
    return load_pack_by_name(pack_name)


def get_evidence_pack() -> EvidencePack:
    """
    Load the active investigation pack (request-scoped, else the default).

    Live path must not touch evals/golden/ (constitution / FR-004).
    """
    return _load_named_pack(current_pack_name())


def reset_evidence_pack_cache() -> None:
    """Test helper to clear the cached packs."""
    _load_named_pack.cache_clear()
