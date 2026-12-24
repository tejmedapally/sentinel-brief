"""Pick the events that start correlation: any event with a seeding rule hit."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from sentinel_brief.attack.behaviors import run_rules
from sentinel_brief.correlate.entities import parse_networks
from sentinel_brief.detect.hits import HitIndex
from sentinel_brief.models import EvidenceEvent


def detect_seeds(
    events: Sequence[EvidenceEvent],
    *,
    metadata: dict[str, Any] | None = None,
    hits: HitIndex | None = None,
) -> list[EvidenceEvent]:
    """
    Return events matched by a seeding rule in either Sigma pack.

    Statistical outliers are deliberately not seeds. An unusual event is a lead,
    and letting it start a chain would pull unrelated accounts into the case.
    """
    index = hits
    if index is None:
        networks = parse_networks((metadata or {}).get("known_internal_subnets"))
        index = run_rules(events, networks=networks)
    return [
        event for event in events if any(hit.seed for hit in index.get(event.event_id, ()))
    ]
