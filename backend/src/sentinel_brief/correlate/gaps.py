"""Coverage gap detection (T037 / FR-007)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from sentinel_brief.attack.data_components import detect_phase_data_gaps
from sentinel_brief.attack.patterns import event_capability
from sentinel_brief.correlate.entities import field_text, ip_is_internal, parse_networks
from sentinel_brief.models import (
    CoverageGap,
    EvidenceEvent,
    SourceType,
    TimelineEntry,
    TimelinePhase,
)


def detect_coverage_gaps(
    *,
    incident_id: str,
    events: Sequence[EvidenceEvent],
    timeline: Sequence[TimelineEntry],
    correlated_events: Sequence[EvidenceEvent] | None = None,
    metadata: dict[str, Any] | None = None,
) -> list[CoverageGap]:
    """Flag missing channels, schema issues, and weak exfil confirmation."""
    _ = incident_id
    gaps: list[CoverageGap] = []
    source_types = {e.source_type for e in events}
    event_names = {e.event_name.lower() for e in events}
    phases = {e.phase for e in timeline}
    chain = list(correlated_events) if correlated_events is not None else list(events)
    networks = parse_networks((metadata or {}).get("known_internal_subnets"))

    if SourceType.ENDPOINT not in source_types and events:
        gaps.append(
            CoverageGap(
                gap_id="GAP-NO-ENDPOINT",
                description=(
                    "No endpoint telemetry in this incident slice; process-level "
                    "behaviours may be under-represented."
                ),
                limits_confidence_for=["execution", "credential_access"],
            )
        )

    if events:
        gaps.append(
            CoverageGap(
                gap_id="GAP-NO-EMAIL",
                description=(
                    "No email channel in the evidence pack; phishing or mail-based "
                    "initial access cannot be confirmed or ruled out."
                ),
                limits_confidence_for=["initial_access"],
            )
        )

    has_dns = any("dns" in name for name in event_names) or any(
        "dns" in str(e.source_type.value).lower() for e in events
    )
    if events and not has_dns:
        gaps.append(
            CoverageGap(
                gap_id="GAP-NO-DNS",
                description=(
                    "No DNS telemetry in the evidence pack; domain resolution for "
                    "external destinations cannot be confirmed from these logs."
                ),
                limits_confidence_for=["command_and_control"],
            )
        )

    schema_hits = [
        e
        for e in events
        if (
            e.event_name.lower() == "failed_logon"
            and field_text(e, "result").lower() == "success"
        )
        or (
            e.event_name.lower() == "user_logon"
            and field_text(e, "result").lower() == "failure"
        )
    ]
    if schema_hits:
        gaps.append(
            CoverageGap(
                gap_id="GAP-SCHEMA-LOGON",
                description=(
                    f"{len(schema_hits)} authentication event(s) have contradictory "
                    "event_name and result fields, so logon success or failure cannot "
                    "be treated as reliable without reconciliation."
                ),
                limits_confidence_for=["credential_access", "initial_access"],
            )
        )

    external_uploads = [
        e
        for e in chain
        if e.event_name.lower() == "file_upload"
        and field_text(e, "bucket_owner").lower() == "external"
    ]
    if external_uploads:
        unmatched = []
        for upload in external_uploads:
            src_ip = field_text(upload, "source_ip")
            src_host = field_text(upload, "source_host")
            matched = False
            for event in events:
                if event_capability(event) != "network_flow":
                    continue
                same_source = (
                    (src_ip and field_text(event, "src_ip") == src_ip)
                    or (src_host and field_text(event, "src_host") == src_host)
                )
                dst_ip = field_text(event, "dst_ip")
                if same_source and dst_ip and not ip_is_internal(dst_ip, networks):
                    matched = True
                    break
            if not matched:
                unmatched.append(upload)
        if unmatched:
            hosts = sorted(
                {
                    field_text(e, "source_host") or field_text(e, "source_ip")
                    for e in unmatched
                    if field_text(e, "source_host") or field_text(e, "source_ip")
                }
            )
            host_bit = f" from {', '.join(hosts)}" if hosts else ""
            gaps.append(
                CoverageGap(
                    gap_id="GAP-EXFIL-EGRESS",
                    description=(
                        "External cloud upload"
                        f"{host_bit} is cited, but perimeter NetFlow shows no matching "
                        "egress from that source to an external destination."
                    ),
                    limits_confidence_for=["exfiltration"],
                )
            )

    if TimelinePhase.COMMAND_AND_CONTROL in phases and SourceType.NETWORK not in source_types:
        gaps.append(
            CoverageGap(
                gap_id="GAP-C2-NETWORK",
                description=(
                    "Command-and-control phase inferred without network source_type "
                    "events in this slice."
                ),
                limits_confidence_for=["command_and_control"],
            )
        )

    gaps.extend(detect_phase_data_gaps(events=events, timeline=timeline))
    return gaps
