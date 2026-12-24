"""Turn raw detector output into the records stored on the investigation."""

from __future__ import annotations

from collections.abc import Collection, Sequence

from sentinel_brief.detect.hits import HitIndex
from sentinel_brief.detect.outliers import OutlierLead
from sentinel_brief.models import Detection, DetectorKind, OutlierStatus


def build_detections(
    *,
    hits: HitIndex,
    outliers: Sequence[OutlierLead],
    chain_ids: Collection[str],
) -> list[Detection]:
    """
    List every rule hit and outlier by event.

    An outlier inside the correlated chain is corroborated by the rules. One
    outside it is demoted: still visible, but not part of the incident.
    """
    records = [
        Detection(
            event_id=event_id,
            detector=DetectorKind(hit.detector),
            rule_id=hit.rule_id,
            title=hit.title or hit.rule_id,
            level=hit.level,
            technique_id=hit.technique_id or None,
            author=hit.author or None,
            seed=hit.seed,
        )
        for event_id, event_hits in hits.items()
        for hit in event_hits
    ]
    records.extend(
        Detection(
            event_id=lead.event_id,
            detector=DetectorKind.OUTLIER,
            rule_id="pyod-iforest",
            title="Statistical outlier",
            level="informational",
            score=lead.score,
            reasons=list(lead.reasons),
            outlier_status=(
                OutlierStatus.CORROBORATED
                if lead.event_id in chain_ids
                else OutlierStatus.DEMOTED
            ),
        )
        for lead in outliers
    )
    return sorted(records, key=lambda item: item.event_id)
