"""Lightweight timing metrics for SC-001 / SC-005 (T065)."""

from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from threading import Lock
from typing import Any


@dataclass
class TimingSample:
    name: str
    seconds: float
    meta: dict[str, Any] = field(default_factory=dict)


class MetricsStore:
    """Process-local timing samples (demo / eval; not a production TSDB)."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._samples: list[TimingSample] = []

    def record(self, name: str, seconds: float, **meta: Any) -> TimingSample:
        sample = TimingSample(name=name, seconds=float(seconds), meta=dict(meta))
        with self._lock:
            self._samples.append(sample)
        return sample

    def clear(self) -> None:
        with self._lock:
            self._samples.clear()

    def snapshot(self) -> list[TimingSample]:
        with self._lock:
            return list(self._samples)

    def summary(self) -> dict[str, Any]:
        samples = self.snapshot()
        by_name: dict[str, list[float]] = {}
        for s in samples:
            by_name.setdefault(s.name, []).append(s.seconds)
        out: dict[str, Any] = {}
        for name, vals in by_name.items():
            out[name] = {
                "count": len(vals),
                "total_s": round(sum(vals), 4),
                "max_s": round(max(vals), 4),
                "min_s": round(min(vals), 4),
                "last_s": round(vals[-1], 4),
            }
        return out


_STORE = MetricsStore()


def get_metrics_store() -> MetricsStore:
    return _STORE


@contextmanager
def timed_section(name: str, **meta: Any) -> Iterator[None]:
    """Record wall time for a named section (build, appendix pack, etc.)."""
    start = time.perf_counter()
    try:
        yield
    finally:
        _STORE.record(name, time.perf_counter() - start, **meta)
