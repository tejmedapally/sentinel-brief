"""Decide how well the logs support an exfiltration claim. No LLM."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from ipaddress import _BaseNetwork

from sentinel_brief.attack.behaviors import phase_for_event
from sentinel_brief.attack.patterns import event_capability
from sentinel_brief.correlate.entities import field_text, ip_is_internal
from sentinel_brief.detect.hits import HitIndex
from sentinel_brief.models import (
    Citation,
    CitationRefType,
    EvidenceEvent,
    ExfiltrationAssessment,
    ExfiltrationStatus,
    TimelinePhase,
)

MATCH_WINDOW = timedelta(hours=1)
# Compression can shrink a transfer, so half the file size still counts as a match.
MIN_BYTES_RATIO = 0.5


def _number(event: EvidenceEvent, key: str) -> float | None:
    try:
        return float(field_text(event, key))
    except ValueError:
        return None


def is_external_upload(event: EvidenceEvent) -> bool:
    return (
        event_capability(event) == "cloud_upload"
        and field_text(event, "bucket_owner").lower() == "external"
    )


def matching_egress(
    upload: EvidenceEvent,
    events: Sequence[EvidenceEvent],
    networks: Sequence[_BaseNetwork],
) -> EvidenceEvent | None:
    """
    First outbound flow that could have carried this upload.

    It must come from the same source, go to an external address within an hour,
    and carry enough bytes when both sizes are logged.
    """
    src_ip = field_text(upload, "source_ip")
    src_host = field_text(upload, "source_host")
    size = _number(upload, "file_size_bytes")
    for event in events:
        if event_capability(event) != "network_flow":
            continue
        same_source = (src_ip and field_text(event, "src_ip") == src_ip) or (
            src_host and field_text(event, "src_host") == src_host
        )
        dst_ip = field_text(event, "dst_ip")
        if not same_source or not dst_ip or ip_is_internal(dst_ip, networks):
            continue
        if abs(event.timestamp - upload.timestamp) > MATCH_WINDOW:
            continue
        sent = _number(event, "bytes_sent")
        if size is not None and sent is not None and sent < size * MIN_BYTES_RATIO:
            continue
        return event
    return None


def _cite(event: EvidenceEvent) -> Citation:
    return Citation(
        ref_type=CitationRefType.EVENT,
        ref_id=event.event_id,
        source_type=event.source_type,
        timestamp=event.timestamp,
    )


def assess_exfiltration(
    *,
    chain: Sequence[EvidenceEvent],
    events: Sequence[EvidenceEvent],
    networks: Sequence[_BaseNetwork],
    hits: HitIndex | None = None,
) -> ExfiltrationAssessment:
    """
    `confirmed` needs two independent sources: every external upload in the
    incident also has a matching outbound flow. One source alone is
    `logged_uncorroborated`.
    """
    uploads = [event for event in chain if is_external_upload(event)]
    other = [
        event
        for event in chain
        if event not in uploads
        and phase_for_event(event, networks=networks, hits=hits) == TimelinePhase.EXFILTRATION
    ]
    if not uploads and not other:
        return ExfiltrationAssessment(
            status=ExfiltrationStatus.NOT_OBSERVED,
            reason=(
                "No upload or large outbound transfer appears in the incident. "
                "That is not proof that no data left."
            ),
        )

    flows = [matching_egress(upload, events, networks) for upload in uploads]
    matched = [flow for flow in flows if flow is not None]
    evidence = uploads + other
    if uploads and len(matched) == len(uploads):
        cited = {event.event_id: event for event in evidence + matched}
        return ExfiltrationAssessment(
            status=ExfiltrationStatus.CONFIRMED,
            reason=(
                "The cloud log records the upload, and network logs show a matching "
                "outbound flow from the same source within an hour."
            ),
            citations=[_cite(event) for event in cited.values()],
        )

    reason = (
        "The cloud log records an upload to an external bucket, but no network flow "
        "from the same source matches it."
        if uploads
        else "Only network logs show a large outbound transfer, with no record of what was sent."
    )
    return ExfiltrationAssessment(
        status=ExfiltrationStatus.LOGGED_UNCORROBORATED,
        reason=reason,
        citations=[_cite(event) for event in evidence],
    )
