"""Blast-radius extraction: hosts and accounts with citations (T036 / FR-007)."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime

from sentinel_brief.correlate.entities import event_hosts, event_users
from sentinel_brief.correlate.graph import build_entity_graph, chain_component_entities
from sentinel_brief.models import (
    BlastKind,
    BlastRadiusItem,
    Citation,
    CitationRefType,
    EvidenceEvent,
)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _citation(event: EvidenceEvent) -> Citation:
    return Citation(
        ref_type=CitationRefType.EVENT,
        ref_id=event.event_id,
        source_type=event.source_type,
        timestamp=_as_utc(event.timestamp),
    )


def _hosts(event: EvidenceEvent) -> list[str]:
    return event_hosts(event)


def _accounts(event: EvidenceEvent) -> list[str]:
    return event_users(event)


def extract_blast_radius(
    *,
    incident_id: str,
    events: Sequence[EvidenceEvent],
    metadata: dict | None = None,
) -> list[BlastRadiusItem]:
    """Deduplicate hosts/accounts from the NetworkX connected component of the chain."""
    by_host: dict[str, list[Citation]] = defaultdict(list)
    by_account: dict[str, list[Citation]] = defaultdict(list)
    graph = build_entity_graph(events, metadata=metadata)
    component = chain_component_entities(graph, [event.event_id for event in events])
    allowed_hosts = {host.lower() for host in component["hosts"]}
    allowed_accounts = {account.lower() for account in component["accounts"]}

    for event in events:
        cite = _citation(event)
        for host in _hosts(event):
            if not allowed_hosts or host.lower() in allowed_hosts:
                by_host[host].append(cite)
        for account in _accounts(event):
            if not allowed_accounts or account.lower() in allowed_accounts:
                by_account[account].append(cite)

    items: list[BlastRadiusItem] = []
    for host in sorted(by_host):
        seen: set[str] = set()
        cites: list[Citation] = []
        for c in by_host[host]:
            if c.ref_id in seen:
                continue
            seen.add(c.ref_id)
            cites.append(c)
        items.append(
            BlastRadiusItem(
                kind=BlastKind.HOST,
                value=host,
                incident_id=incident_id,
                citations=cites,
            )
        )
    for account in sorted(by_account):
        seen = set()
        cites = []
        for c in by_account[account]:
            if c.ref_id in seen:
                continue
            seen.add(c.ref_id)
            cites.append(c)
        items.append(
            BlastRadiusItem(
                kind=BlastKind.ACCOUNT,
                value=account,
                incident_id=incident_id,
                citations=cites,
            )
        )
    return items
