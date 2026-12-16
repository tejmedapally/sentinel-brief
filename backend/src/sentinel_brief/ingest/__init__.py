"""Evidence ingest: load packs, strip notes, integrity hashes, time windows."""

from sentinel_brief.ingest.loader import EvidencePack, load_default_pack, load_evidence_pack
from sentinel_brief.ingest.strip import assert_no_notes, strip_notes
from sentinel_brief.ingest.window import (
    WindowBounds,
    WindowedEvidence,
    apply_window,
    resolve_window_bounds,
)

__all__ = [
    "EvidencePack",
    "WindowBounds",
    "WindowedEvidence",
    "apply_window",
    "assert_no_notes",
    "load_default_pack",
    "load_evidence_pack",
    "resolve_window_bounds",
    "strip_notes",
]
