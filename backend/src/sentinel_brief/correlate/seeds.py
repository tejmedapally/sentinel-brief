"""High-signal seed detection over normalized events."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from typing import Any

from sentinel_brief.attack.behaviors import match_behaviors
from sentinel_brief.attack.patterns import event_capability, get_pattern_pack
from sentinel_brief.correlate.entities import (
    event_users,
    field_text,
    ip_is_internal,
    parse_networks,
)
from sentinel_brief.models import EvidenceEvent


def _is_auth_failure(event: EvidenceEvent) -> bool:
    result = field_text(event, "result").lower()
    cap = event_capability(event)
    if result == "failure":
        return (
            cap in {"auth_failure", "auth_success", "auth_logoff"}
            or "logon" in event.event_name.lower()
        )
    return cap == "auth_failure" and result != "success"


def _beacon_keys(
    events: Sequence[EvidenceEvent],
    networks: list[Any],
    *,
    min_count: int,
) -> set[tuple[str, str, str]]:
    groups: dict[tuple[str, str, str], int] = defaultdict(int)
    for event in events:
        if event_capability(event) != "network_flow":
            continue
        dst_ip = field_text(event, "dst_ip")
        if not dst_ip or ip_is_internal(dst_ip, networks):
            continue
        src = field_text(event, "src_ip") or field_text(event, "src_host")
        port = field_text(event, "dst_port")
        if not src:
            continue
        groups[(src.lower(), dst_ip.lower(), port)] += 1
    return {key for key, count in groups.items() if count >= min_count}


def _auth_burst_ids(events: Sequence[EvidenceEvent]) -> set[str]:
    pack = get_pattern_pack()
    brute_n = pack.threshold("auth_bruteforce_failures", 5)
    spray_n = pack.threshold("auth_spray_accounts", 5)
    by_user: dict[str, list[EvidenceEvent]] = defaultdict(list)
    by_source: dict[str, list[EvidenceEvent]] = defaultdict(list)
    for event in events:
        if not _is_auth_failure(event):
            continue
        users = event_users(event)
        user = users[0].lower() if users else ""
        source = (
            field_text(event, "source_ip")
            or field_text(event, "src_ip")
            or field_text(event, "source_host")
        ).lower()
        if user:
            by_user[user].append(event)
        if source:
            by_source[source].append(event)

    seed_ids: set[str] = set()
    for rows in by_user.values():
        if len(rows) >= brute_n:
            seed_ids.update(event.event_id for event in rows)
    for rows in by_source.values():
        accounts = {u.lower() for event in rows for u in event_users(event)}
        if len(accounts) >= spray_n:
            seed_ids.update(event.event_id for event in rows)
    return seed_ids


def _cloud_mass_access_ids(events: Sequence[EvidenceEvent]) -> set[str]:
    pack = get_pattern_pack()
    needed = pack.threshold("cloud_mass_access", 8)
    by_user: dict[str, list[EvidenceEvent]] = defaultdict(list)
    for event in events:
        if event_capability(event) != "cloud_download":
            continue
        users = event_users(event)
        if not users:
            continue
        by_user[users[0].lower()].append(event)
    seed_ids: set[str] = set()
    for rows in by_user.values():
        if len(rows) >= needed:
            seed_ids.update(event.event_id for event in rows)
    return seed_ids


def detect_seeds(
    events: Sequence[EvidenceEvent],
    *,
    metadata: dict[str, Any] | None = None,
) -> list[EvidenceEvent]:
    """Return high-signal events using field rules and pack subnet metadata."""
    pack = get_pattern_pack()
    networks = parse_networks((metadata or {}).get("known_internal_subnets"))
    beacon_keys = _beacon_keys(
        events,
        networks,
        min_count=pack.threshold("beacon_min_count", 2),
    )
    burst_ids = _auth_burst_ids(events)
    mass_ids = _cloud_mass_access_ids(events)
    seeds: list[EvidenceEvent] = []
    seen: set[str] = set()
    for event in events:
        hits = match_behaviors(event, networks=networks)
        is_seed = any(hit.seed for hit in hits)
        if event.event_id in burst_ids or event.event_id in mass_ids:
            is_seed = True
        if event_capability(event) == "network_flow":
            dst_ip = field_text(event, "dst_ip")
            src = field_text(event, "src_ip") or field_text(event, "src_host")
            port = field_text(event, "dst_port")
            if src and dst_ip and (src.lower(), dst_ip.lower(), port) in beacon_keys:
                is_seed = True
            elif dst_ip and ip_is_internal(dst_ip, networks):
                # Internal connections are supporting evidence, not seeds by themselves.
                is_seed = is_seed and any(
                    hit.rule_id not in {"external-web-c2", "external-c2"} for hit in hits
                )
        if is_seed and event.event_id not in seen:
            seeds.append(event)
            seen.add(event.event_id)
    return seeds
