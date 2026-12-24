"""Statistical outliers with PyOD's Isolation Forest.

This is a lead generator. An outlier is an unusual event, not a malicious one,
so it never seeds the chain, never maps to ATT&CK and never becomes a finding.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

from sentinel_brief.correlate.entities import event_hosts, event_users, field_text
from sentinel_brief.models import EvidenceEvent

CONTAMINATION = 0.05
RANDOM_STATE = 42
# Below this, "rare" says more about the sample size than about the event.
MIN_EVENTS = 50
MAX_REASONS = 3

_RARITY_LABELS = {
    "event_name": "rare event type",
    "process": "rare process",
    "lineage": "rare parent and child process",
    "user_host": "account rarely seen on this host",
    "user_agent": "rare user agent",
    "destination": "rare network destination",
    "port": "rare destination port",
    "logon_type": "rare logon type",
    "bucket": "rare storage bucket",
}
_AMOUNT_LABELS = {
    "file_size": "unusually large file",
    "bytes_sent": "unusually large transfer",
    "command_length": "unusually long command line",
}


@dataclass(frozen=True)
class OutlierLead:
    event_id: str
    score: float
    reasons: tuple[str, ...]


def _values(event: EvidenceEvent) -> dict[str, str]:
    users, hosts = event_users(event), event_hosts(event)
    process = field_text(event, "process_name")
    parent = field_text(event, "parent_process")
    raw = {
        "event_name": event.event_name,
        "process": process,
        "lineage": f"{parent}>{process}" if parent and process else "",
        "user_host": f"{users[0]}@{hosts[0]}" if users and hosts else "",
        "user_agent": field_text(event, "user_agent"),
        "destination": field_text(event, "dst_ip"),
        "port": field_text(event, "dst_port"),
        "logon_type": field_text(event, "logon_type"),
        "bucket": field_text(event, "bucket"),
    }
    return {key: value.lower() for key, value in raw.items()}


def _log_amount(text: str) -> float:
    try:
        return math.log10(1 + max(0.0, float(text)))
    except ValueError:
        return 0.0


def _features(events: Sequence[EvidenceEvent]) -> tuple[list[str], list[list[float]]]:
    """
    One row per event. A categorical value scores by how rare it is among the
    events that carry that field; a missing field scores 0.
    """
    values = [_values(event) for event in events]
    counts = {key: Counter(row[key] for row in values if row[key]) for key in _RARITY_LABELS}
    totals = {key: sum(counter.values()) for key, counter in counts.items()}
    names = [*_RARITY_LABELS, *_AMOUNT_LABELS]
    rows = []
    for event, row in zip(events, values, strict=True):
        rarity = [
            -math.log(counts[key][row[key]] / totals[key]) if row[key] else 0.0
            for key in _RARITY_LABELS
        ]
        amounts = [
            _log_amount(field_text(event, "file_size_bytes")),
            _log_amount(field_text(event, "bytes_sent")),
            math.log10(1 + len(field_text(event, "command_line"))),
        ]
        rows.append(rarity + amounts)
    return names, rows


def _reasons(names: list[str], row: list[float], columns: list[list[float]]) -> tuple[str, ...]:
    """Name the features on which this event sits in the top 5% of the pack."""
    labels = {**_RARITY_LABELS, **_AMOUNT_LABELS}
    ranked = []
    for name, value, column in zip(names, row, columns, strict=True):
        if value <= 0:
            continue
        higher = sum(1 for other in column if other >= value) / len(column)
        if higher <= CONTAMINATION:
            ranked.append((higher, labels[name]))
    ranked.sort()
    top = tuple(label for _, label in ranked[:MAX_REASONS])
    return top or ("unusual combination of otherwise ordinary values",)


def detect_outliers(events: Sequence[EvidenceEvent]) -> list[OutlierLead]:
    """Return the most unusual events, highest score first. Same input, same output."""
    if len(events) < MIN_EVENTS:
        return []
    # PyOD takes several seconds to import, so only a build pays for it.
    import numpy as np
    from pyod.models.iforest import IForest

    names, rows = _features(events)
    matrix = np.asarray(rows, dtype=float)
    model = IForest(
        n_estimators=200, contamination=CONTAMINATION, random_state=RANDOM_STATE
    )
    model.fit(matrix)
    columns = [list(column) for column in zip(*rows, strict=True)]
    probabilities = model.predict_proba(matrix)[:, 1]
    leads = [
        OutlierLead(
            event_id=event.event_id,
            score=round(float(probability), 3),
            reasons=_reasons(names, row, columns),
        )
        for event, row, label, probability in zip(
            events, rows, model.labels_, probabilities, strict=True
        )
        if label == 1
    ]
    return sorted(leads, key=lambda lead: (-lead.score, lead.event_id))
