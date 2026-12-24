"""NetworkX entity graph over actors, hosts, IPs, files, and buckets."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import networkx as nx

from sentinel_brief.correlate.entities import (
    event_buckets,
    event_files,
    event_hosts,
    event_ips,
    event_users,
    field_text,
    hub_hosts,
    ip_is_internal,
    parse_networks,
)
from sentinel_brief.models import EvidenceEvent


def _node(kind: str, value: str) -> str:
    return f"{kind}:{value.lower()}"


def build_entity_graph(
    events: Sequence[EvidenceEvent],
    *,
    metadata: dict[str, Any] | None = None,
) -> nx.Graph:
    """Build an undirected event↔entity graph. Original events stay on node attrs."""
    graph = nx.Graph()
    networks = parse_networks((metadata or {}).get("known_internal_subnets"))
    hubs = hub_hosts(events)
    for event in events:
        graph.add_node(event.event_id, kind="event", event=event)
        for user in event_users(event):
            entity = _node("user", user)
            graph.add_node(entity, kind="user", value=user)
            graph.add_edge(event.event_id, entity)
        for host in event_hosts(event):
            entity = _node("host", host)
            graph.add_node(entity, kind="host", value=host, hub=host.lower() in hubs)
            graph.add_edge(event.event_id, entity)
        for path in event_files(event):
            entity = _node("file", path)
            graph.add_node(entity, kind="file", value=path)
            graph.add_edge(event.event_id, entity)
        owner = field_text(event, "bucket_owner").lower()
        if owner == "external":
            for bucket in event_buckets(event):
                entity = _node("bucket", bucket)
                graph.add_node(entity, kind="bucket", value=bucket)
                graph.add_edge(event.event_id, entity)
        for ip in event_ips(event):
            entity = _node("ip", ip)
            internal = ip_is_internal(ip, networks)
            graph.add_node(entity, kind="ip", value=ip, internal=internal)
            graph.add_edge(event.event_id, entity)
    return graph


def expansion_neighbors(graph: nx.Graph, event_id: str) -> set[str]:
    """Return entity nodes that may expand the attack chain from one event."""
    allowed: set[str] = set()
    if event_id not in graph:
        return allowed
    for neighbor in graph.neighbors(event_id):
        attrs = graph.nodes[neighbor]
        kind = attrs.get("kind")
        if kind == "host" and attrs.get("hub"):
            continue
        if kind == "ip" and attrs.get("internal"):
            continue
        allowed.add(neighbor)
    return allowed


def expand_chain_events(
    graph: nx.Graph,
    seed_ids: Sequence[str],
) -> list[str]:
    """Walk the NetworkX graph from seed events using the same hub/internal-IP rules."""
    selected: set[str] = {sid for sid in seed_ids if sid in graph}
    frontier = set(selected)
    entities: set[str] = set()
    for seed in selected:
        entities.update(expansion_neighbors(graph, seed))

    changed = True
    while changed:
        changed = False
        for entity in list(entities):
            for neighbor in graph.neighbors(entity):
                if graph.nodes[neighbor].get("kind") != "event":
                    continue
                if neighbor in selected:
                    continue
                selected.add(neighbor)
                frontier.add(neighbor)
                entities.update(expansion_neighbors(graph, neighbor))
                changed = True
    return sorted(selected)


def chain_component_entities(
    graph: nx.Graph,
    event_ids: Sequence[str],
) -> dict[str, list[str]]:
    """Return hosts and accounts in the connected component(s) of the cited chain."""
    nodes: set[str] = set()
    for event_id in event_ids:
        if event_id not in graph:
            continue
        for component in nx.connected_components(graph):
            if event_id in component:
                nodes.update(component)
                break
    hosts = sorted(
        str(graph.nodes[node].get("value"))
        for node in nodes
        if graph.nodes[node].get("kind") == "host"
    )
    users = sorted(
        str(graph.nodes[node].get("value"))
        for node in nodes
        if graph.nodes[node].get("kind") == "user"
    )
    return {"hosts": hosts, "accounts": users}


def graph_slice(
    graph: nx.Graph,
    *,
    event_id: str | None = None,
    host: str | None = None,
    username: str | None = None,
    hops: int = 1,
) -> dict[str, Any]:
    """Return a bounded subgraph around an event, host, or account."""
    start: str | None = None
    if event_id and event_id in graph:
        start = event_id
    elif host:
        candidate = _node("host", host)
        if candidate in graph:
            start = candidate
    elif username:
        candidate = _node("user", username)
        if candidate in graph:
            start = candidate
    if start is None:
        return {"nodes": [], "edges": [], "events": []}

    depth = max(1, min(int(hops), 3))
    lengths = nx.single_source_shortest_path_length(graph, start, cutoff=depth)
    nodes = []
    events = []
    for node in lengths:
        attrs = graph.nodes[node]
        kind = attrs.get("kind")
        nodes.append({"id": node, "kind": kind, "value": attrs.get("value") or node})
        if kind == "event":
            event = attrs.get("event")
            if event is not None:
                events.append(event.event_id)
    edges = [
        {"source": left, "target": right}
        for left, right in graph.subgraph(lengths).edges()
    ]
    return {"nodes": nodes, "edges": edges, "events": sorted(set(events))}
