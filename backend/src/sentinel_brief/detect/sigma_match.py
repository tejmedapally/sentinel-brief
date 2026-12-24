"""Evaluate Sigma rules in memory from pySigma's parsed condition tree.

pySigma resolves the YAML, modifiers (`contains`, `all`, `windash`, `cidr`, …)
and conditions (`not`, `1 of selection_*`, …). This module only walks the
result, so any rule it accepts keeps its published meaning. A construct that
cannot be evaluated raises at load time instead of silently never matching.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sigma.collection import SigmaCollection
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.correlations import SigmaCorrelationRule, SigmaCorrelationType
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

from sentinel_brief.detect.view import LogSource, SigmaView

Fields = Mapping[str, Any]
Predicate = Callable[[Fields], bool]
ValueTest = Callable[[Any], bool]


class UnsupportedSigma(ValueError):
    """The rule uses a Sigma feature this evaluator does not implement."""


# --- Values -------------------------------------------------------------------


def _string_test(value: SigmaString) -> ValueTest:
    pattern = ""
    for part in value.s:
        if part is SpecialChars.WILDCARD_MULTI:
            pattern += ".*"
        elif part is SpecialChars.WILDCARD_SINGLE:
            pattern += "."
        elif isinstance(part, str):
            pattern += re.escape(part)
        else:
            raise UnsupportedSigma(f"placeholder in string value: {value}")
    flags = re.DOTALL
    if not isinstance(value, SigmaCasedString):
        flags |= re.IGNORECASE
    compiled = re.compile(pattern, flags)
    return lambda actual: actual is not None and compiled.fullmatch(str(actual)) is not None


def _regex_test(value: SigmaRegularExpression) -> ValueTest:
    flags = 0
    for flag in value.flags:
        flags |= value.sigma_to_python_flags[flag]
    compiled = re.compile(str(value.regexp), flags)
    return lambda actual: actual is not None and compiled.search(str(actual)) is not None


def _cidr_test(value: SigmaCIDRExpression) -> ValueTest:
    network = ipaddress.ip_network(value.cidr, strict=False)

    def test(actual: Any) -> bool:
        try:
            return ipaddress.ip_address(str(actual)) in network
        except ValueError:
            return False

    return test


def _compare_test(value: SigmaCompareExpression) -> ValueTest:
    limit = float(value.number.number)
    compare: dict[str, Callable[[float], bool]] = {
        "LT": lambda n: n < limit,
        "LTE": lambda n: n <= limit,
        "GT": lambda n: n > limit,
        "GTE": lambda n: n >= limit,
    }
    check = compare.get(value.op.name)
    if check is None:
        raise UnsupportedSigma(f"comparison operator {value.op.name}")

    def test(actual: Any) -> bool:
        try:
            return check(float(actual))
        except (TypeError, ValueError):
            return False

    return test


def _value_test(value: Any) -> ValueTest:
    if isinstance(value, SigmaExpansion):
        tests = [_value_test(item) for item in value.values]
        return lambda actual: any(test(actual) for test in tests)
    if isinstance(value, SigmaString):
        return _string_test(value)
    if isinstance(value, SigmaRegularExpression):
        return _regex_test(value)
    if isinstance(value, SigmaCIDRExpression):
        return _cidr_test(value)
    if isinstance(value, SigmaCompareExpression):
        return _compare_test(value)
    if isinstance(value, SigmaNumber):
        expected = str(value.number)
        return lambda actual: actual is not None and str(actual) == expected
    if isinstance(value, SigmaBool):
        wanted = str(value.boolean).lower()
        return lambda actual: actual is not None and str(actual).lower() == wanted
    if isinstance(value, SigmaNull):
        return lambda actual: actual is None
    if isinstance(value, SigmaExists):
        expected_present = bool(value.exists)
        return lambda actual: (actual is not None) is expected_present
    raise UnsupportedSigma(f"value type {type(value).__name__}")


# --- Conditions ---------------------------------------------------------------


def compile_condition(node: Any) -> Predicate:
    if isinstance(node, ConditionAND):
        parts = [compile_condition(arg) for arg in node.args]
        return lambda fields: all(part(fields) for part in parts)
    if isinstance(node, ConditionOR):
        parts = [compile_condition(arg) for arg in node.args]
        return lambda fields: any(part(fields) for part in parts)
    if isinstance(node, ConditionNOT):
        inner = compile_condition(node.args[0])
        return lambda fields: not inner(fields)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        key = str(node.field).lower()
        test = _value_test(node.value)
        return lambda fields: test(fields.get(key))
    if isinstance(node, ConditionValueExpression):
        # Keyword search: unbound values match anywhere in any field.
        value = node.value
        if isinstance(value, SigmaString) and not isinstance(value, SigmaCasedString):
            needle = str(value).strip("*").lower()
            return lambda fields: any(needle in str(v).lower() for v in fields.values())
        test = _value_test(value)
        return lambda fields: any(test(v) for v in fields.values())
    raise UnsupportedSigma(f"condition node {type(node).__name__}")


def condition_fields(node: Any) -> set[str]:
    """Field names a parsed condition reads (lower-case)."""
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return {str(node.field).lower()}
    found: set[str] = set()
    for arg in getattr(node, "args", None) or []:
        found |= condition_fields(arg)
    return found


# --- Rules --------------------------------------------------------------------


@dataclass(frozen=True)
class CompiledRule:
    """An event rule ready to run."""

    rule: SigmaRule
    logsource: LogSource
    predicate: Predicate
    fields: frozenset[str]

    @property
    def key(self) -> str:
        return str(self.rule.id or self.rule.name or self.rule.title)

    def matches(self, view: SigmaView) -> bool:
        mine, theirs = self.logsource, view.logsource
        if mine.category != theirs.category or mine.service != theirs.service:
            return False
        if mine.product is not None and mine.product != theirs.product:
            return False
        return self.predicate(view.fields)


@dataclass(frozen=True)
class ObservedEvent:
    event_id: str
    timestamp: datetime
    view: SigmaView


def compile_rule(rule: SigmaRule) -> CompiledRule:
    if rule.errors:
        raise UnsupportedSigma(f"{rule.title}: {rule.errors[0]}")
    trees = [condition.parsed for condition in rule.detection.parsed_condition]
    predicates = [compile_condition(tree) for tree in trees]
    source = rule.logsource
    return CompiledRule(
        rule=rule,
        logsource=LogSource(
            category=source.category, product=source.product, service=source.service
        ),
        predicate=lambda fields: any(predicate(fields) for predicate in predicates),
        fields=frozenset().union(*(condition_fields(tree) for tree in trees)),
    )


def load_rules(
    text: str,
) -> tuple[list[CompiledRule], list[SigmaCorrelationRule]]:
    """Parse one YAML file into compiled event rules and correlation rules."""
    events: list[CompiledRule] = []
    correlations: list[SigmaCorrelationRule] = []
    for rule in SigmaCollection.from_yaml(text).rules:
        if isinstance(rule, SigmaCorrelationRule):
            if rule.type not in {
                SigmaCorrelationType.EVENT_COUNT,
                SigmaCorrelationType.VALUE_COUNT,
            }:
                raise UnsupportedSigma(f"{rule.title}: correlation {rule.type}")
            correlations.append(rule)
        else:
            events.append(compile_rule(rule))
    return events, correlations


def _meets(count: int, rule: SigmaCorrelationRule) -> bool:
    limit = rule.condition.count
    return {
        "LT": count < limit,
        "LTE": count <= limit,
        "GT": count > limit,
        "GTE": count >= limit,
        "EQ": count == limit,
    }[rule.condition.op.name]


def correlated_event_ids(
    rule: SigmaCorrelationRule,
    base_matches: Mapping[str, Sequence[ObservedEvent]],
) -> set[str]:
    """
    Events inside any sliding window that satisfies a Sigma correlation rule.

    `base_matches` maps a base rule's name or id to the events it matched.
    """
    pool: dict[str, ObservedEvent] = {}
    for reference in rule.rules:
        for item in base_matches.get(reference.reference, ()):
            pool[item.event_id] = item

    group_keys = [str(name).lower() for name in (rule.group_by or [])]
    groups: dict[tuple[str, ...], list[ObservedEvent]] = defaultdict(list)
    for item in pool.values():
        values = [item.view.fields.get(key) for key in group_keys]
        if any(value is None for value in values):
            continue
        groups[tuple(str(value).lower() for value in values)].append(item)

    span = timedelta(seconds=rule.timespan.seconds)
    counted_field = str(rule.condition.fieldref or "").lower()
    selected: set[str] = set()
    for members in groups.values():
        members.sort(key=lambda item: (item.timestamp, item.event_id))
        start = 0
        for end, last in enumerate(members):
            while last.timestamp - members[start].timestamp > span:
                start += 1
            window = members[start : end + 1]
            if rule.type == SigmaCorrelationType.VALUE_COUNT:
                values = {
                    str(item.view.fields[counted_field]).lower()
                    for item in window
                    if counted_field in item.view.fields
                }
                count = len(values)
            else:
                count = len(window)
            if _meets(count, rule):
                selected.update(item.event_id for item in window)
    return selected
