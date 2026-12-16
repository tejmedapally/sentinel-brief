"""Blast-radius extraction: hosts and accounts with citations (T036 / FR-007)."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime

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
        in_context_pad=event.in_context_pad,
    )


def _hosts(event: EvidenceEvent) -> list[str]:
    values: list[str] = []
    for key in ("hostname", "source_host", "dest_host", "src_host", "dst_host"):
        val = event.raw_fields.get(key)
        if val:
            text = str(val).strip()
            if text and text not in values:
                values.append(text)
    return values


def _accounts(event: EvidenceEvent) -> list[str]:
    values: list[str] = []
    for key in ("username", "user", "account"):
        val = event.raw_fields.get(key)
        if val:
            text = str(val).strip()
            if text and text not in values:
                values.append(text)
    return values


def extract_blast_radius(
    *,
    incident_id: str,
    events: Sequence[EvidenceEvent],
) -> list[BlastRadiusItem]:
    """Deduplicate hosts/accounts across incident events with ≥1 citation each."""
    by_host: dict[str, list[Citation]] = defaultdict(list)
    by_account: dict[str, list[Citation]] = defaultdict(list)

    for event in events:
        cite = _citation(event)
        for host in _hosts(event):
            by_host[host].append(cite)
        for account in _accounts(event):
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
