"""ATT&CK data-component coverage checks. Components do not tag techniques."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from sentinel_brief.attack.patterns import event_capability
from sentinel_brief.config import get_settings
from sentinel_brief.models import CoverageGap, EvidenceEvent, Finding, TimelineEntry

_BACKEND_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_PATH = _BACKEND_ROOT.parent / "data" / "attack" / "data_components.json"


@dataclass(frozen=True)
class DataComponent:
    component_id: str
    name: str
    capabilities: tuple[str, ...]


@dataclass(frozen=True)
class DataComponentPack:
    version: str
    components: dict[str, DataComponent]
    phase_requires: dict[str, tuple[str, ...]]
    technique_requires: dict[str, tuple[str, ...]]


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


@lru_cache
def get_data_component_pack() -> DataComponentPack:
    settings = get_settings()
    configured = getattr(settings, "data_components_path", "") or ""
    path = settings.resolve_path(configured) if configured else _DEFAULT_PATH
    data = _read_json(path)
    components: dict[str, DataComponent] = {}
    for component_id, row in dict(data.get("components") or {}).items():
        if not isinstance(row, dict):
            continue
        components[str(component_id)] = DataComponent(
            component_id=str(component_id),
            name=str(row.get("name") or component_id),
            capabilities=tuple(str(c) for c in (row.get("capabilities") or [])),
        )
    phase_requires = {
        str(phase): tuple(str(c) for c in (needed or []))
        for phase, needed in dict(data.get("phase_requires") or {}).items()
    }
    technique_requires = {
        str(tid).upper(): tuple(str(c) for c in (needed or []))
        for tid, needed in dict(data.get("technique_requires") or {}).items()
    }
    return DataComponentPack(
        version=str(data.get("version") or "unknown"),
        components=components,
        phase_requires=phase_requires,
        technique_requires=technique_requires,
    )


def reset_data_component_cache() -> None:
    get_data_component_pack.cache_clear()


def observed_capabilities(events: Sequence[EvidenceEvent]) -> set[str]:
    found: set[str] = set()
    for event in events:
        cap = event_capability(event)
        if cap:
            found.add(cap)
    return found


def present_components(
    events: Sequence[EvidenceEvent],
    pack: DataComponentPack | None = None,
) -> set[str]:
    catalogue = pack or get_data_component_pack()
    caps = observed_capabilities(events)
    present: set[str] = set()
    for component_id, component in catalogue.components.items():
        if any(cap in caps for cap in component.capabilities):
            present.add(component_id)
    return present


def _required_for_technique(
    technique_id: str,
    pack: DataComponentPack,
) -> tuple[str, ...]:
    tid = technique_id.strip().upper()
    if tid in pack.technique_requires:
        return pack.technique_requires[tid]
    if "." in tid:
        parent = tid.split(".", 1)[0]
        return pack.technique_requires.get(parent, ())
    return ()


def detect_phase_data_gaps(
    *,
    events: Sequence[EvidenceEvent],
    timeline: Sequence[TimelineEntry],
) -> list[CoverageGap]:
    """Flag phases whose required ATT&CK data components are absent from the pack."""
    pack = get_data_component_pack()
    present = present_components(events, pack)
    phases = {entry.phase.value for entry in timeline}
    gaps: list[CoverageGap] = []
    seen: set[str] = set()
    for phase, needed in pack.phase_requires.items():
        if phase not in phases:
            continue
        missing = [component_id for component_id in needed if component_id not in present]
        for component_id in missing:
            gap_id = f"GAP-DATA-{component_id.upper().replace('_', '-')}"
            if gap_id in seen:
                continue
            seen.add(gap_id)
            component = pack.components.get(component_id)
            name = component.name if component else component_id
            gaps.append(
                CoverageGap(
                    gap_id=gap_id,
                    description=(
                        f"Timeline includes {phase.replace('_', ' ')}, but the evidence "
                        f"pack has no {name} telemetry. Coverage for this phase is limited "
                        "by the missing ATT&CK data component."
                    ),
                    limits_confidence_for=[phase],
                )
            )
    return gaps


def detect_technique_data_gaps(
    *,
    events: Sequence[EvidenceEvent],
    findings: Sequence[Finding],
) -> list[CoverageGap]:
    """Flag mapped techniques whose required data components are absent."""
    pack = get_data_component_pack()
    present = present_components(events, pack)
    gaps: list[CoverageGap] = []
    seen: set[str] = set()
    for finding in findings:
        for tech in finding.attack_techniques:
            missing = [
                component_id
                for component_id in _required_for_technique(tech.technique_id, pack)
                if component_id not in present
            ]
            for component_id in missing:
                gap_id = f"GAP-DATA-{component_id.upper().replace('_', '-')}"
                if gap_id in seen:
                    continue
                seen.add(gap_id)
                component = pack.components.get(component_id)
                name = component.name if component else component_id
                gaps.append(
                    CoverageGap(
                        gap_id=gap_id,
                        description=(
                            f"Mapped technique {tech.technique_id} expects {name} "
                            "telemetry, which is not present in this evidence pack."
                        ),
                        limits_confidence_for=[finding.finding_id, tech.technique_id],
                    )
                )
    return gaps
