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
    """Flag coverage limits that are evidenced by the pack, timeline, or chain."""
    _ = incident_id
    gaps: list[CoverageGap] = []
    source_types = {e.source_type for e in events}
    phases = {e.phase for e in timeline}
    chain = list(correlated_events) if correlated_events is not None else list(events)
    networks = parse_networks((metadata or {}).get("known_internal_subnets"))
    declared = (metadata or {}).get("source_types")
    declared_sources = (
        {str(name).strip().lower() for name in declared}
        if isinstance(declared, dict)
        else set()
    )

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

    observed_sources = {source.value for source in source_types}
    existing_ids = {gap.gap_id for gap in gaps}
    for source_name in sorted(declared_sources):
        if source_name in observed_sources or not events:
            continue
        gap_id = f"GAP-NO-{source_name.upper().replace('_', '-')}"
        if gap_id in existing_ids:
            continue
        gaps.append(
            CoverageGap(
                gap_id=gap_id,
                description=(
                    f"Pack metadata lists {source_name} telemetry, but no "
                    f"{source_name} events are present in this evidence slice."
                ),
                limits_confidence_for=["reconstruction"],
            )
        )
        existing_ids.add(gap_id)

    if chain and TimelinePhase.INITIAL_ACCESS not in phases:
        earliest = sorted(chain, key=lambda event: (event.timestamp, event.event_id))[0]
        parent = field_text(earliest, "parent_process")
        host = field_text(earliest, "hostname") or field_text(earliest, "source_host")
        parent_bit = f", parent {parent}" if parent else ""
        host_bit = f" on {host}" if host else ""
        gaps.append(
            CoverageGap(
                gap_id="GAP-INITIAL-ACCESS",
                description=(
                    "No initial-access phase is evidenced on the reconstructed "
                    f"timeline. Earliest correlated activity is {earliest.event_id} "
                    f"({earliest.event_name}{host_bit}{parent_bit}). The delivery "
                    "vector is not present in the cited logs."
                ),
                limits_confidence_for=["initial_access"],
            )
        )

    truncated = [
        event
        for event in chain
        if field_text(event, "command_line").endswith("...")
    ]
    if truncated:
        ids = ", ".join(event.event_id for event in truncated)
        gaps.append(
            CoverageGap(
                gap_id="GAP-TRUNCATED-COMMAND",
                description=(
                    f"Command line on {ids} is truncated, so the full encoded "
                    "payload cannot be confirmed from the cited endpoint events."
                ),
                limits_confidence_for=["execution", "defense_evasion"],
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
        sample = ", ".join(event.event_id for event in schema_hits[:4])
        gaps.append(
            CoverageGap(
                gap_id="GAP-SCHEMA-LOGON",
                description=(
                    f"{len(schema_hits)} authentication event(s) have contradictory "
                    "event_name and result fields, so logon success or failure cannot "
                    f"be treated as reliable without reconciliation. Examples: {sample}."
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
            upload_ids = ", ".join(event.event_id for event in unmatched)
            gaps.append(
                CoverageGap(
                    gap_id="GAP-EXFIL-EGRESS",
                    description=(
                        f"External cloud upload {upload_ids}{host_bit} is cited, but "
                        "perimeter NetFlow shows no matching egress from that source "
                        "to an external destination."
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
