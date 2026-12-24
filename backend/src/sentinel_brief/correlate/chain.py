"""Correlate a cited attack chain from seed events via a NetworkX entity graph."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from sentinel_brief.attack.behaviors import match_behaviors
from sentinel_brief.correlate.entities import hub_hosts, parse_networks
from sentinel_brief.correlate.graph import build_entity_graph, expand_chain_events
from sentinel_brief.correlate.seeds import detect_seeds
from sentinel_brief.models import EvidenceEvent


@dataclass
class CorrelationResult:
    events: list[EvidenceEvent]
    seed_ids: list[str] = field(default_factory=list)
    hub_hosts: list[str] = field(default_factory=list)


def correlate_chain(
    events: Sequence[EvidenceEvent],
    *,
    metadata: dict[str, Any] | None = None,
) -> CorrelationResult:
    """
    Build the investigation chain.

    Seeds come from generic behavior rules. NetworkX expands through users,
    non-hub hosts, files, external IPs, and external buckets. Shared identity
    hubs such as domain controllers do not fan out to unrelated accounts.
    """
    if not events:
        return CorrelationResult(events=[])

    networks = parse_networks((metadata or {}).get("known_internal_subnets"))
    seeds = detect_seeds(events, metadata=metadata)
    hubs = hub_hosts(events)
    by_id = {event.event_id: event for event in events}

    if not seeds:
        mapped = [
            event
            for event in events
            if match_behaviors(event, networks=networks)
        ]
        return CorrelationResult(
            events=mapped,
            seed_ids=[],
            hub_hosts=sorted(hubs),
        )

    graph = build_entity_graph(events, metadata=metadata)
    selected_ids = expand_chain_events(graph, [seed.event_id for seed in seeds])
    ordered = sorted(
        (by_id[event_id] for event_id in selected_ids if event_id in by_id),
        key=lambda event: (event.timestamp, event.event_id),
    )
    return CorrelationResult(
        events=ordered,
        seed_ids=[seed.event_id for seed in seeds],
        hub_hosts=sorted(hubs),
    )
