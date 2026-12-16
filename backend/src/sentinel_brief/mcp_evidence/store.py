"""In-memory evidence pack for MCP tools (never reads evals/golden)."""

from __future__ import annotations

from functools import lru_cache

from sentinel_brief.ingest.loader import EvidencePack, load_default_pack


@lru_cache
def get_evidence_pack() -> EvidencePack:
    """
    Lazy-load the configured SIEM pack once per process.

    Live path must not touch evals/golden/ (constitution / FR-004).
    """
    return load_default_pack()


def reset_evidence_pack_cache() -> None:
    """Test helper to clear the cached pack."""
    get_evidence_pack.cache_clear()
