"""ATT&CK phases and techniques for events, taken from Sigma rule hits."""

from __future__ import annotations

from collections.abc import Sequence
from ipaddress import _BaseNetwork

from sentinel_brief.attack.catalogue import AttackCatalogue, get_attack_catalogue
from sentinel_brief.correlate.entities import parse_networks
from sentinel_brief.detect.hits import BehaviorHit, HitIndex, merge_hits, unique_techniques
from sentinel_brief.detect.packs import run_custom, run_sigmahq
from sentinel_brief.models import EvidenceEvent, TechniqueEvidencing, TimelinePhase

__all__ = [
    "BehaviorHit",
    "match_behaviors",
    "phase_for_event",
    "primary_tactic",
    "run_rules",
    "tactic_to_phase",
]


def run_rules(
    events: Sequence[EvidenceEvent],
    *,
    networks: Sequence[_BaseNetwork] | None = None,
) -> dict[str, list[BehaviorHit]]:
    """Run both rule packs. Custom rules rank first because they pin one tactic."""
    nets = networks if networks is not None else parse_networks(None)
    return merge_hits(run_custom(events, nets), run_sigmahq(events, nets))


def match_behaviors(
    event: EvidenceEvent,
    *,
    networks: Sequence[_BaseNetwork] | None = None,
    hits: HitIndex | None = None,
) -> list[BehaviorHit]:
    """
    Technique hits for one event.

    Pass `hits` from the detection step to reuse its result. Without it, the
    rules run on this event alone, so multi-event rules cannot match.
    """
    index = hits if hits is not None else run_rules([event], networks=networks)
    return unique_techniques(index.get(event.event_id, ()))


_TACTIC_ALIASES = {
    "stealth": "defense_evasion",
    "defense_impairment": "defense_evasion",
}


def tactic_to_phase(tactic: str) -> TimelinePhase:
    token = tactic.strip().lower().replace("-", "_")
    token = _TACTIC_ALIASES.get(token, token)
    try:
        return TimelinePhase(token)
    except ValueError:
        return TimelinePhase.UNMAPPED


def primary_tactic(
    hit: BehaviorHit,
    catalogue: AttackCatalogue | None = None,
) -> str | None:
    if hit.tactic:
        return hit.tactic
    cat = catalogue or get_attack_catalogue()
    rec = cat.get(hit.technique_id)
    if rec is None or len(rec.tactics) != 1:
        return None
    return rec.tactics[0]


def phase_for_event(
    event: EvidenceEvent,
    *,
    catalogue: AttackCatalogue | None = None,
    networks: Sequence[_BaseNetwork] | None = None,
    hits: HitIndex | None = None,
) -> TimelinePhase:
    cat = catalogue or get_attack_catalogue()
    matched = match_behaviors(event, networks=networks, hits=hits)
    ranked = [h for h in matched if h.evidencing == TechniqueEvidencing.DIRECT] + [
        h for h in matched if h.evidencing != TechniqueEvidencing.DIRECT
    ]
    for hit in ranked:
        tactic = primary_tactic(hit, cat)
        if tactic:
            phase = tactic_to_phase(tactic)
            if phase != TimelinePhase.UNMAPPED:
                return phase
    return TimelinePhase.UNMAPPED
