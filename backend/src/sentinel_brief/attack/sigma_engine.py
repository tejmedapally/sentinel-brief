"""Load local Sigma rules with pySigma and match CanonicalEvent dictionaries."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Any

import yaml
from sigma.collection import SigmaCollection

from sentinel_brief.attack.behaviors import BehaviorHit
from sentinel_brief.config import get_settings
from sentinel_brief.correlate.entities import field_text
from sentinel_brief.models import EvidenceEvent, TechniqueEvidencing


@dataclass(frozen=True)
class SigmaRuleMatch:
    rule_id: str
    technique_id: str
    seed: bool
    title: str


def _event_view(event: EvidenceEvent) -> dict[str, Any]:
    view: dict[str, Any] = {
        "event_name": event.event_name,
        "source_type": event.source_type.value,
        "event_id": event.event_id,
    }
    view.update(event.raw_fields or {})
    view.update(event.canonical or {})
    for key in (
        "parent_process",
        "process_name",
        "command_line",
        "target_process",
        "bucket_owner",
    ):
        text = field_text(event, key)
        if text:
            view.setdefault(key, text)
    return {str(k): v for k, v in view.items() if v not in (None, "")}


def _as_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


def _field_matches(actual: Any, expected: Any, modifier: str | None) -> bool:
    actual_text = str(actual).lower()
    options = [item.lower() for item in _as_list(expected)]
    if modifier == "contains":
        return any(option in actual_text for option in options)
    if modifier == "endswith":
        return any(actual_text.endswith(option) for option in options)
    if modifier == "startswith":
        return any(actual_text.startswith(option) for option in options)
    return any(actual_text == option for option in options)


def _selection_matches(view: dict[str, Any], selection: Any) -> bool:
    if not isinstance(selection, dict):
        return False
    lowered = {str(k).lower(): v for k, v in view.items()}
    for raw_key, expected in selection.items():
        key = str(raw_key)
        modifier = None
        if "|" in key:
            field, modifier = key.split("|", 1)
        else:
            field = key
        actual = view.get(field)
        if actual in (None, ""):
            actual = lowered.get(field.lower())
        if actual in (None, ""):
            return False
        if not _field_matches(actual, expected, modifier):
            return False
    return True


def _condition_matches(view: dict[str, Any], detection: dict[str, Any]) -> bool:
    condition = str(detection.get("condition") or "").strip().lower()
    named = {
        name: _selection_matches(view, body)
        for name, body in detection.items()
        if name != "condition"
    }
    if condition == "selection":
        return bool(named.get("selection"))
    if " and " in condition:
        parts = [part.strip() for part in condition.split(" and ")]
        return all(named.get(part) for part in parts)
    if " or " in condition:
        parts = [part.strip() for part in condition.split(" or ")]
        return any(named.get(part) for part in parts)
    return bool(named.get(condition))


@lru_cache
def load_sigma_rules() -> tuple[tuple[dict[str, Any], SigmaRuleMatch], ...]:
    settings = get_settings()
    root = settings.resolve_path(settings.detections_path) / "sigma"
    loaded: list[tuple[dict[str, Any], SigmaRuleMatch]] = []
    if not root.is_dir():
        return ()
    for path in sorted(root.glob("*.yml")):
        text = path.read_text(encoding="utf-8-sig")
        SigmaCollection.from_yaml(text)
        for doc in yaml.safe_load_all(text):
            if not isinstance(doc, dict):
                continue
            custom = dict(doc.get("custom") or {})
            detection = dict(doc.get("detection") or {})
            loaded.append(
                (
                    detection,
                    SigmaRuleMatch(
                        rule_id=str(custom.get("rule_id") or doc.get("id") or path.stem),
                        technique_id=str(custom.get("technique_id") or ""),
                        seed=bool(custom.get("seed")),
                        title=str(doc.get("title") or path.stem),
                    ),
                )
            )
    return tuple(loaded)


def reset_sigma_cache() -> None:
    load_sigma_rules.cache_clear()


def match_sigma_rules(event: EvidenceEvent) -> list[BehaviorHit]:
    view = _event_view(event)
    hits: list[BehaviorHit] = []
    for detection, rule in load_sigma_rules():
        if not rule.technique_id:
            continue
        if _condition_matches(view, detection):
            hits.append(
                BehaviorHit(
                    rule_id=rule.rule_id,
                    technique_id=rule.technique_id,
                    evidencing=TechniqueEvidencing.DIRECT,
                    seed=rule.seed,
                    sources=("pysigma",),
                )
            )
    return hits
