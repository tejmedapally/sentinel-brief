"""Entity extraction for correlation graphs."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence
from pathlib import PureWindowsPath
from typing import Any

from sentinel_brief.models import EvidenceEvent

HOST_KEYS = (
    "host.name",
    "source.host",
    "destination.host",
    "hostname",
    "source_host",
    "dest_host",
    "src_host",
    "dst_host",
)
USER_KEYS = ("user.name", "username", "user", "account")
IP_KEYS = ("source.ip", "destination.ip", "source_ip", "dest_ip", "src_ip", "dst_ip")
FILE_KEYS = ("file.path", "file.name", "file_name", "file_path")
RFC1918 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
HUB_USER_THRESHOLD = 3


_FIELD_ALIASES = {
    "hostname": "host.name",
    "source_host": "source.host",
    "src_host": "source.host",
    "dest_host": "destination.host",
    "dst_host": "destination.host",
    "username": "user.name",
    "user": "user.name",
    "account": "user.name",
    "source_ip": "source.ip",
    "src_ip": "source.ip",
    "dest_ip": "destination.ip",
    "dst_ip": "destination.ip",
    "dst_port": "destination.port",
    "process_name": "process.name",
    "parent_process": "process.parent.name",
    "process_path": "process.executable",
    "command_line": "process.command_line",
    "target_process": "process.target.name",
    "file_path": "file.path",
    "file_name": "file.name",
    "file_size_bytes": "file.size",
    "service_name": "service.name",
    "service_path": "service.executable",
    "result": "event.outcome",
    "action": "event.action",
    "logon_type": "logon.type",
    "bucket": "cloud.bucket.name",
    "bucket_owner": "cloud.bucket.owner",
    "permission": "cloud.permission",
    "bytes_sent": "network.bytes_out",
    "protocol": "network.protocol",
}


def field_value(event: EvidenceEvent, key: str) -> Any:
    canonical = event.canonical or {}
    if key in canonical and canonical[key] not in (None, ""):
        return canonical[key]
    alias = _FIELD_ALIASES.get(key)
    lookup = alias or (key if "." in key else None)
    if lookup and lookup in canonical and canonical[lookup] not in (None, ""):
        return canonical[lookup]
    if key in event.raw_fields and event.raw_fields[key] not in (None, ""):
        return event.raw_fields[key]
    if lookup:
        for raw_key, canon in _FIELD_ALIASES.items():
            if canon == lookup and event.raw_fields.get(raw_key) not in (None, ""):
                return event.raw_fields[raw_key]
    return None


def field_text(event: EvidenceEvent, key: str) -> str:
    val = field_value(event, key)
    if val is None:
        return ""
    return str(val).strip()


def event_hosts(event: EvidenceEvent) -> list[str]:
    values: list[str] = []
    for key in HOST_KEYS:
        text = field_text(event, key)
        if text and text not in values:
            values.append(text)
    return values


def event_users(event: EvidenceEvent) -> list[str]:
    values: list[str] = []
    for key in USER_KEYS:
        text = field_text(event, key)
        if text and text not in values:
            values.append(text)
    return values


def event_ips(event: EvidenceEvent) -> list[str]:
    values: list[str] = []
    for key in IP_KEYS:
        text = field_text(event, key)
        if text and text not in values:
            values.append(text)
    return values


def event_files(event: EvidenceEvent) -> list[str]:
    values: list[str] = []
    for key in FILE_KEYS:
        text = field_text(event, key)
        if not text:
            continue
        name = PureWindowsPath(text.replace("/", "\\")).name or text
        for item in (text, name):
            if item and item not in values:
                values.append(item)
    return values


def event_buckets(event: EvidenceEvent) -> list[str]:
    bucket = field_text(event, "bucket")
    return [bucket] if bucket else []


def parse_networks(cidrs: Iterable[str] | None) -> list[ipaddress._BaseNetwork]:
    networks: list[ipaddress._BaseNetwork] = []
    for raw in cidrs or []:
        text = str(raw).strip()
        if not text:
            continue
        try:
            networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            continue
    return networks or list(RFC1918)


def ip_is_internal(value: str, networks: Sequence[ipaddress._BaseNetwork]) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(addr in network for network in networks)


def hub_hosts(events: Sequence[EvidenceEvent], *, threshold: int = HUB_USER_THRESHOLD) -> set[str]:
    users_by_host: dict[str, set[str]] = {}
    for event in events:
        users = {u.lower() for u in event_users(event)}
        if not users:
            continue
        for host in event_hosts(event):
            users_by_host.setdefault(host.lower(), set()).update(users)
    return {host for host, users in users_by_host.items() if len(users) >= threshold}
