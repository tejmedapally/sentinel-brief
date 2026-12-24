"""Correlate a cited attack chain from seed events via a NetworkX entity graph."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from sentinel_brief.attack.behaviors import match_behaviors, run_rules
from sentinel_brief.correlate.entities import hub_hosts, parse_networks
from sentinel_brief.correlate.graph import build_entity_graph, expand_chain_events
from sentinel_brief.correlate.seeds import detect_seeds
from sentinel_brief.detect.hits import HitIndex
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
    hits: HitIndex | None = None,
) -> CorrelationResult:
    """
    Build the investigation chain.

    Seeds come from Sigma rule hits. NetworkX expands through users,
    non-hub hosts, files, external IPs, and external buckets. Shared identity
    hubs such as domain controllers do not fan out to unrelated accounts.
    """
    if not events:
        return CorrelationResult(events=[])

    index = hits
    if index is None:
        networks = parse_networks((metadata or {}).get("known_internal_subnets"))
        index = run_rules(events, networks=networks)
    seeds = detect_seeds(events, metadata=metadata, hits=index)
    hubs = hub_hosts(events)
    by_id = {event.event_id: event for event in events}

    if not seeds:
        mapped = [event for event in events if match_behaviors(event, hits=index)]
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
