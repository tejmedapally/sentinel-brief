"""Shared hit record produced by both Sigma rule packs."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from sentinel_brief.models import TechniqueEvidencing

SIGMAHQ = "sigmahq"
CUSTOM = "custom"
OUTLIER = "outlier"


@dataclass(frozen=True)
class BehaviorHit:
    """One rule match on one event, for one ATT&CK technique."""

    rule_id: str
    technique_id: str
    evidencing: TechniqueEvidencing
    tactic: str | None = None
    seed: bool = False
    sources: tuple[str, ...] = ()
    detector: str = CUSTOM
    title: str = ""
    level: str = "medium"
    author: str = ""


HitIndex = Mapping[str, Sequence[BehaviorHit]]


def merge_hits(*packs: HitIndex) -> dict[str, list[BehaviorHit]]:
    """Combine packs per event. Earlier packs rank first when phases are assigned."""
    merged: dict[str, list[BehaviorHit]] = {}
    for pack in packs:
        for event_id, hits in pack.items():
            merged.setdefault(event_id, []).extend(hits)
    return merged


def unique_techniques(hits: Iterable[BehaviorHit]) -> list[BehaviorHit]:
    """Keep the first hit per technique, preserving rank order."""
    seen: set[str] = set()
    out: list[BehaviorHit] = []
    for hit in hits:
        if not hit.technique_id or hit.technique_id in seen:
            continue
        seen.add(hit.technique_id)
        out.append(hit)
    return out
