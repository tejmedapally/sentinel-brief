"""Load and run the two Sigma rule packs: vendored SigmaHQ rules and custom rules."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import _BaseNetwork
from pathlib import Path
from typing import Any

from sigma.correlations import SigmaCorrelationRule

from sentinel_brief.config import get_settings
from sentinel_brief.detect.hits import CUSTOM, SIGMAHQ, BehaviorHit
from sentinel_brief.detect.sigma_match import (
    CompiledRule,
    ObservedEvent,
    correlated_event_ids,
    load_rules,
)
from sentinel_brief.detect.view import build_view
from sentinel_brief.models import EvidenceEvent, TechniqueEvidencing

_TECHNIQUE_RE = re.compile(r"^t\d{4}(?:\.\d{3})?$", re.IGNORECASE)
_NON_TACTIC_RE = re.compile(r"^[tsg]\d{4}", re.IGNORECASE)
_ALERT_LEVELS = frozenset({"medium", "high", "critical"})


@dataclass(frozen=True)
class RuleTemplate:
    """The hits one rule produces. Empty when the rule only feeds a correlation."""

    hits: tuple[BehaviorHit, ...]


@dataclass(frozen=True)
class SigmaPack:
    name: str
    rules: tuple[tuple[CompiledRule, RuleTemplate], ...]
    correlations: tuple[tuple[SigmaCorrelationRule, RuleTemplate], ...]


def rule_digest(text: str) -> str:
    """SHA-256 that ignores line-ending changes made by git on Windows."""
    return hashlib.sha256(text.replace("\r\n", "\n").encode("utf-8")).hexdigest()


def _attack_tags(rule: Any) -> tuple[list[str], list[str]]:
    techniques: list[str] = []
    tactics: list[str] = []
    for tag in rule.tags:
        if tag.namespace != "attack":
            continue
        if _TECHNIQUE_RE.match(tag.name):
            techniques.append(tag.name.upper())
        elif not _NON_TACTIC_RE.match(tag.name):
            tactics.append(tag.name.lower())
    return techniques, tactics


def _level(rule: Any) -> str:
    return rule.level.name.lower() if rule.level else "medium"


def _custom_template(rule: Any) -> RuleTemplate:
    settings = dict((rule.custom_attributes or {}).get("custom") or {})
    if settings.get("base"):
        return RuleTemplate(hits=())
    techniques, tactics = _attack_tags(rule)
    if len(techniques) > 1 or len(tactics) > 1:
        raise ValueError(f"custom rule {rule.name} must map to one technique and one tactic")
    if not rule.name or not rule.references:
        raise ValueError(f"custom rule {rule.title!r} needs a name and a reference")
    return RuleTemplate(
        hits=(
            BehaviorHit(
                rule_id=str(rule.name),
                technique_id=techniques[0] if techniques else "",
                evidencing=TechniqueEvidencing(str(settings.get("evidencing") or "inferred")),
                tactic=tactics[0] if tactics else None,
                seed=bool(settings.get("seed")),
                sources=tuple(str(ref) for ref in rule.references),
                detector=CUSTOM,
                title=str(rule.title),
                level=_level(rule),
            ),
        )
    )


def _sigmahq_template(rule: Any, url: str) -> RuleTemplate:
    """
    Turn a stock rule into a hit without overstating what one event shows.

    A SigmaHQ rule lists every technique it could cover. The Office child-process
    rule, for example, is tagged WMI and Regsvr32 even when the child was cmd.exe.
    So a technique is mapped only when the rule names exactly one, and only at
    medium level or above. Every hit is still recorded and can still seed a chain.
    """
    techniques, tactics = _attack_tags(rule)
    level = _level(rule)
    alerting = level in _ALERT_LEVELS
    specific = alerting and len(techniques) == 1
    return RuleTemplate(
        hits=(
            BehaviorHit(
                rule_id=str(rule.id),
                technique_id=techniques[0] if specific else "",
                evidencing=TechniqueEvidencing.DIRECT,
                tactic=tactics[0] if specific and len(tactics) == 1 else None,
                seed=alerting,
                sources=(url,),
                detector=SIGMAHQ,
                author=str(rule.author or ""),
                title=str(rule.title),
                level=level,
            ),
        )
    )


def _detections_root() -> Path:
    settings = get_settings()
    return settings.resolve_path(settings.detections_path)


@lru_cache
def custom_pack() -> SigmaPack:
    rules: list[tuple[CompiledRule, RuleTemplate]] = []
    correlations: list[tuple[SigmaCorrelationRule, RuleTemplate]] = []
    paths = sorted((_detections_root() / "custom").glob("*.yml"))
    if not paths:
        raise FileNotFoundError(f"no custom Sigma rules in {_detections_root() / 'custom'}")
    for path in paths:
        events, correlated = load_rules(path.read_text(encoding="utf-8-sig"))
        rules.extend((item, _custom_template(item.rule)) for item in events)
        correlations.extend((item, _custom_template(item)) for item in correlated)
    return SigmaPack(name=CUSTOM, rules=tuple(rules), correlations=tuple(correlations))


@lru_cache
def sigmahq_pack() -> SigmaPack:
    root = _detections_root() / "sigmahq"
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8-sig"))
    base = f"{manifest['repository']}/blob/{manifest['commit']}"
    rules: list[tuple[CompiledRule, RuleTemplate]] = []
    for paths in manifest["rules"].values():
        for relative in paths:
            events, _ = load_rules((root / relative).read_text(encoding="utf-8-sig"))
            rules.extend(
                (item, _sigmahq_template(item.rule, f"{base}/{relative}")) for item in events
            )
    return SigmaPack(name=SIGMAHQ, rules=tuple(rules), correlations=())


def reset_sigma_packs() -> None:
    custom_pack.cache_clear()
    sigmahq_pack.cache_clear()


def run_pack(
    pack: SigmaPack,
    events: Sequence[EvidenceEvent],
    networks: Sequence[_BaseNetwork],
) -> dict[str, list[BehaviorHit]]:
    """Return hits per event ID. Events with no hit are absent."""
    observed: list[ObservedEvent] = []
    for event in events:
        view = build_view(event, networks)
        if view is not None:
            observed.append(
                ObservedEvent(event_id=event.event_id, timestamp=event.timestamp, view=view)
            )

    found: dict[str, list[BehaviorHit]] = {}
    matched: dict[str, list[ObservedEvent]] = {}
    for rule, template in pack.rules:
        rows = [item for item in observed if rule.matches(item.view)]
        if not rows:
            continue
        for reference in {str(rule.rule.name or ""), str(rule.rule.id or "")} - {""}:
            matched[reference] = rows
        for item in rows:
            if template.hits:
                found.setdefault(item.event_id, []).extend(template.hits)
    for correlation, template in pack.correlations:
        for event_id in sorted(correlated_event_ids(correlation, matched)):
            found.setdefault(event_id, []).extend(template.hits)
    return found


def run_custom(
    events: Sequence[EvidenceEvent], networks: Sequence[_BaseNetwork]
) -> dict[str, list[BehaviorHit]]:
    return run_pack(custom_pack(), events, networks)


def run_sigmahq(
    events: Sequence[EvidenceEvent], networks: Sequence[_BaseNetwork]
) -> dict[str, list[BehaviorHit]]:
    return run_pack(sigmahq_pack(), events, networks)
