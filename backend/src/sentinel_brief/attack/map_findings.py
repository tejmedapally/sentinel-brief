"""Deterministic ATT&CK mapping onto findings (T038). No LLM required."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from sentinel_brief.attack.behaviors import match_behaviors
from sentinel_brief.attack.catalogue import AttackCatalogue, get_attack_catalogue
from sentinel_brief.correlate.entities import parse_networks
from sentinel_brief.detect.hits import HitIndex
from sentinel_brief.models import (
    AttackTechniqueRef,
    CitationRefType,
    EvidenceEvent,
    Finding,
    TechniqueEvidencing,
)


def techniques_for_event(
    event: EvidenceEvent,
    catalogue: AttackCatalogue,
    *,
    metadata: dict[str, Any] | None = None,
    hits: HitIndex | None = None,
) -> list[AttackTechniqueRef]:
    networks = parse_networks((metadata or {}).get("known_internal_subnets"))
    refs: list[AttackTechniqueRef] = []
    seen: set[str] = set()
    for hit in match_behaviors(event, networks=networks, hits=hits):
        if hit.technique_id in seen:
            continue
        rec = catalogue.get(hit.technique_id)
        if rec is None:
            continue
        seen.add(hit.technique_id)
        refs.append(
            AttackTechniqueRef(
                technique_id=rec.technique_id,
                name=rec.name,
                evidencing=hit.evidencing,
            )
        )
    return refs


def map_techniques_onto_findings(
    findings: Sequence[Finding],
    events: Sequence[EvidenceEvent],
    *,
    catalogue: AttackCatalogue | None = None,
    metadata: dict[str, Any] | None = None,
    hits: HitIndex | None = None,
) -> list[Finding]:
    """
    Attach attack_techniques to each finding from cited events (deterministic).
    Catalogue supplies display names; technique IDs come from evidenced behavior rules.
    """
    cat = catalogue or get_attack_catalogue()
    events_by_id = {e.event_id: e for e in events}
    updated: list[Finding] = []

    for finding in findings:
        event_ids = [
            c.ref_id for c in finding.citations if c.ref_type == CitationRefType.EVENT
        ]
        refs: list[AttackTechniqueRef] = []
        seen: set[str] = set()
        for eid in event_ids:
            ev = events_by_id.get(eid)
            if ev is None:
                continue
            for ref in techniques_for_event(ev, cat, metadata=metadata, hits=hits):
                if ref.technique_id in seen:
                    continue
                seen.add(ref.technique_id)
                refs.append(ref)
        updated.append(finding.model_copy(update={"attack_techniques": refs}))
    return updated


def collect_incident_techniques(findings: Sequence[Finding]) -> list[AttackTechniqueRef]:
    """Deduplicated techniques across findings for panel display (direct preferred)."""
    best: dict[str, AttackTechniqueRef] = {}
    for finding in findings:
        for ref in finding.attack_techniques:
            prev = best.get(ref.technique_id)
            if prev is None or (
                prev.evidencing == TechniqueEvidencing.INFERRED
                and ref.evidencing == TechniqueEvidencing.DIRECT
            ):
                best[ref.technique_id] = ref
    return [best[k] for k in sorted(best)]
