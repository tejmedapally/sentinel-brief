"""Project evidence events onto Sigma's standard field names and log sources.

Both rule packs read this one view, so a stock SigmaHQ rule and a custom rule
see the same `Image`, `ParentImage`, `CommandLine`, `EventID`, and so on.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from ipaddress import _BaseNetwork
from pathlib import PureWindowsPath
from typing import Any

from sentinel_brief.attack.patterns import event_capability
from sentinel_brief.correlate.entities import field_text, field_value, ip_is_internal
from sentinel_brief.models import EvidenceEvent


@dataclass(frozen=True)
class LogSource:
    category: str | None = None
    product: str | None = None
    service: str | None = None


@dataclass(frozen=True)
class SigmaView:
    """Lower-cased field name → value, plus the log source the event belongs to."""

    logsource: LogSource
    fields: dict[str, Any]


_LOGSOURCES: dict[str, LogSource] = {
    "process_start": LogSource(category="process_creation", product="windows"),
    "process_access": LogSource(category="process_access", product="windows"),
    "file_create": LogSource(category="file_event", product="windows"),
    "file_delete": LogSource(category="file_delete", product="windows"),
    "service_create": LogSource(product="windows", service="system"),
    "auth_success": LogSource(product="windows", service="security"),
    "auth_failure": LogSource(product="windows", service="security"),
    "auth_logoff": LogSource(product="windows", service="security"),
    "network_flow": LogSource(category="firewall"),
    # No SigmaHQ equivalent exists for these, so only custom rules can target them.
    "service_delete": LogSource(product="sentinel", service="service_delete"),
    "cloud_upload": LogSource(product="sentinel", service="cloud_upload"),
    "cloud_download": LogSource(product="sentinel", service="cloud_download"),
    "cloud_share": LogSource(product="sentinel", service="cloud_share"),
}

_LOGON_TYPES = {
    "interactive": 2,
    "network": 3,
    "remote": 3,
    "batch": 4,
    "service": 5,
    "unlock": 7,
    "networkcleartext": 8,
    "newcredentials": 9,
    "remoteinteractive": 10,
    "cachedinteractive": 11,
}


def _image(path: str, name: str) -> str:
    """
    Full image path when the log has one, else `\\name`.

    Many events carry only a folder in `process_path`. Joining folder and name
    would invent a path and trip "binary in an unusual folder" rules.
    """
    if path and name:
        base = PureWindowsPath(path.replace("/", "\\")).name
        return path if base.lower() == name.lower() else f"\\{name}"
    text = path or name
    if not text:
        return ""
    return text if "\\" in text else f"\\{text}"


def _logon_type(event: EvidenceEvent) -> int | None:
    raw = field_text(event, "logon_type").lower().replace("_", "").replace(" ", "")
    if raw.isdigit():
        return int(raw)
    return _LOGON_TYPES.get(raw)


def _logon_event_id(event: EvidenceEvent, capability: str) -> int | None:
    """4624/4625/4634, or None when event_name and result contradict each other."""
    if capability == "auth_logoff":
        return 4634
    result = field_text(event, "result").lower()
    if result == "failure":
        return 4625
    if capability == "auth_failure":
        return None if result == "success" else 4625
    return 4624


def build_view(event: EvidenceEvent, networks: Sequence[_BaseNetwork]) -> SigmaView | None:
    """Return the Sigma view, or None when the event has no known log source."""
    capability = event_capability(event)
    logsource = _LOGSOURCES.get(capability or "")
    if capability is None or logsource is None:
        return None

    fields: dict[str, Any] = dict(event.raw_fields or {})
    fields["event_name"] = event.event_name
    user = field_text(event, "username")
    host = field_text(event, "hostname") or field_text(event, "source_host")
    fields["User"] = user
    fields["Computer"] = host

    if capability == "process_start":
        fields["Image"] = _image(
            field_text(event, "process_path"), field_text(event, "process_name")
        )
        fields["ParentImage"] = _image("", field_text(event, "parent_process"))
        fields["CommandLine"] = field_text(event, "command_line")
        fields["IntegrityLevel"] = field_text(event, "integrity_level").capitalize()
    elif capability == "process_access":
        fields["SourceImage"] = _image(
            field_text(event, "process_path"), field_text(event, "process_name")
        )
        fields["TargetImage"] = _image("", field_text(event, "target_process"))
        fields["GrantedAccess"] = field_text(event, "access_rights")
    elif capability in {"file_create", "file_delete"}:
        fields["Image"] = _image(
            field_text(event, "process_path"), field_text(event, "process_name")
        )
        fields["TargetFilename"] = field_text(event, "file_path") or field_text(
            event, "file_name"
        )
        fields["FileSize"] = field_value(event, "file_size_bytes")
    elif capability in {"service_create", "service_delete"}:
        fields["ServiceName"] = field_text(event, "service_name")
        fields["ImagePath"] = field_text(event, "service_path")
        if capability == "service_create":
            fields["EventID"] = 7045
            fields["Provider_Name"] = "Service Control Manager"
    elif capability.startswith("auth_"):
        fields["EventID"] = _logon_event_id(event, capability)
        fields["LogonType"] = _logon_type(event)
        fields["TargetUserName"] = user
        fields["IpAddress"] = field_text(event, "source_ip")
        fields["WorkstationName"] = field_text(event, "source_host")
        fields["SourceKey"] = (
            field_text(event, "source_ip") or field_text(event, "source_host")
        )
    elif capability == "network_flow":
        dst_ip = field_text(event, "dst_ip")
        fields["src_ip"] = field_text(event, "src_ip") or field_text(event, "src_host")
        fields["dst_ip"] = dst_ip
        fields["dst_port"] = field_value(event, "dst_port")
        fields["bytes_sent"] = field_value(event, "bytes_sent")
        # Pack metadata decides what is internal, not a hard-coded range.
        fields["dst_is_external"] = (
            str(bool(dst_ip) and not ip_is_internal(dst_ip, networks)).lower()
        )
    else:
        fields["bucket_owner"] = field_text(event, "bucket_owner")
        fields["user_agent"] = field_text(event, "user_agent")

    return SigmaView(
        logsource=logsource,
        fields={
            str(key).lower(): value
            for key, value in fields.items()
            if value not in (None, "")
        },
    )
