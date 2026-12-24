"""The three detectors, the exfiltration status and the event lookup."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from sentinel_brief.config import get_settings
from sentinel_brief.correlate.build import build_investigation, get_cached_api_dict
from sentinel_brief.correlate.chain import correlate_chain
from sentinel_brief.correlate.entities import parse_networks
from sentinel_brief.correlate.event_lookup import describe_event, list_events
from sentinel_brief.correlate.exfiltration import assess_exfiltration
from sentinel_brief.detect.outliers import detect_outliers
from sentinel_brief.detect.packs import (
    custom_pack,
    rule_digest,
    run_custom,
    run_sigmahq,
    sigmahq_pack,
)
from sentinel_brief.detect.sigma_match import ObservedEvent, compile_rule, load_rules
from sentinel_brief.detect.view import build_view
from sentinel_brief.guardrails.exfiltration import overclaims_exfiltration
from sentinel_brief.models import (
    EvidenceEvent,
    ExfiltrationStatus,
    Incident,
    SourceType,
    TimelinePhase,
)
from sentinel_brief.packs import load_pack_by_name

NETWORKS = parse_networks(["10.0.0.0/16"])
START = datetime(2026, 6, 10, 12, 0, tzinfo=UTC)


def _event(event_id: str, name: str, source: SourceType, minutes: float = 0, **fields: object):
    return EvidenceEvent(
        event_id=event_id,
        source_type=source,
        timestamp=START + timedelta(minutes=minutes),
        event_name=name,
        raw_fields=fields,
    )


def _failed(event_id: str, minutes: float, user: str = "alice", ip: str = "10.0.1.5"):
    return _event(
        event_id,
        "failed_logon",
        SourceType.AUTH,
        minutes,
        username=user,
        result="failure",
        source_ip=ip,
        logon_type="network",
    )


def _rule_ids(hits, event_id: str) -> set[str]:
    return {hit.rule_id for hit in hits.get(event_id, [])}


def test_vendored_sigmahq_rules_are_unmodified() -> None:
    settings = get_settings()
    root = settings.resolve_path(settings.detections_path) / "sigmahq"
    expected = json.loads((root / "checksums.json").read_text(encoding="utf-8"))
    assert len(expected) == len(sigmahq_pack().rules)
    for path, digest in expected.items():
        assert rule_digest((root / path).read_text(encoding="utf-8")) == digest


def test_each_pack_finds_the_intrusion_on_its_own() -> None:
    pack = load_pack_by_name()
    networks = parse_networks(pack.metadata.get("known_internal_subnets"))
    chain = {event.event_id for event in correlate_chain(pack.events, metadata=pack.metadata).events}
    for hits in (run_custom(pack.events, networks), run_sigmahq(pack.events, networks)):
        seeds = {eid for eid, rows in hits.items() if any(row.seed for row in rows)}
        assert "EVT-0222" in seeds
        assert seeds <= chain


def test_custom_rules_each_cite_a_reference() -> None:
    pack = custom_pack()
    hits = [hit for _, template in (*pack.rules, *pack.correlations) for hit in template.hits]
    assert hits
    assert all(hit.sources for hit in hits)


@pytest.mark.parametrize(
    ("minutes", "expected"),
    [([0, 10, 20, 30, 40], True), ([0, 10, 20, 30], False), ([0, 60, 120, 180, 240], False)],
)
def test_brute_force_needs_five_failures_inside_an_hour(minutes, expected) -> None:
    events = [_failed(f"EVT-{i}", minute) for i, minute in enumerate(minutes)]
    hits = run_custom(events, NETWORKS)
    assert all(("auth-bruteforce" in _rule_ids(hits, e.event_id)) is expected for e in events)


def test_password_spray_counts_accounts_not_attempts() -> None:
    spray = [_failed(f"EVT-{i}", i, user=f"user{i}") for i in range(5)]
    single = [_failed(f"EVT-{i}", i) for i in range(5)]
    assert "auth-password-spray" in _rule_ids(run_custom(spray, NETWORKS), "EVT-0")
    assert "auth-password-spray" not in _rule_ids(run_custom(single, NETWORKS), "EVT-0")


def test_failed_logoff_is_not_a_failed_logon() -> None:
    logoff = _event(
        "EVT-1", "user_logoff", SourceType.AUTH, username="alice", result="failure"
    )
    assert "failed-logon" not in _rule_ids(run_custom([logoff], NETWORKS), "EVT-1")


def test_matcher_honours_not_and_all_modifiers() -> None:
    rules, _ = load_rules(
        """
title: Matcher check
logsource: {category: process_creation, product: windows}
detection:
  selection:
    CommandLine|contains|all: ['alpha', 'beta']
  filter:
    ParentImage|endswith: '\\\\trusted.exe'
  condition: selection and not filter
"""
    )
    rule = compile_rule(rules[0].rule)

    def matches(command: str, parent: str) -> bool:
        event = _event(
            "EVT-1",
            "process_create",
            SourceType.ENDPOINT,
            process_name="x.exe",
            command_line=command,
            parent_process=parent,
        )
        view = build_view(event, NETWORKS)
        assert view is not None
        return rule.matches(ObservedEvent("EVT-1", START, view).view)

    assert matches("x BETA alpha", "other.exe")
    assert not matches("x alpha", "other.exe")
    assert not matches("x alpha beta", "trusted.exe")


def test_outliers_are_repeatable_leads_that_never_enter_the_chain() -> None:
    state = build_investigation(user_id="unit-outliers")
    rows = [row for row in state.detections if row.detector == "outlier"]
    assert rows
    assert all(row.reasons and row.score is not None for row in rows)
    assert not any(row.seed or row.technique_id for row in rows)

    pack = load_pack_by_name()
    assert detect_outliers(pack.events) == detect_outliers(pack.events)
    chain = {e.event_id for e in correlate_chain(pack.events, metadata=pack.metadata).events}
    cited = {c.ref_id for entry in state.incidents[0].timeline for c in entry.citations}
    assert cited == chain
    for row in rows:
        assert (row.outlier_status == "corroborated") is (row.event_id in chain)


def _upload(**fields: object) -> EvidenceEvent:
    values = {
        "source_ip": "10.0.1.5",
        "bucket": "drop",
        "bucket_owner": "external",
        "file_size_bytes": 1_000_000,
    }
    return _event("EVT-UP", "file_upload", SourceType.CLOUD_STORAGE, **(values | fields))


def _flow(minutes: float = 5, sent: int | None = 1_000_000, src: str = "10.0.1.5"):
    fields = {"src_ip": src, "dst_ip": "203.0.113.9", "dst_port": 443}
    if sent is not None:
        fields["bytes_sent"] = sent
    return _event("EVT-NET", "network_connection", SourceType.NETWORK, minutes, **fields)


@pytest.mark.parametrize(
    ("flow", "status"),
    [
        (None, "logged_uncorroborated"),
        (_flow(), "confirmed"),
        (_flow(sent=None), "confirmed"),
        (_flow(sent=1_000), "logged_uncorroborated"),
        (_flow(minutes=90), "logged_uncorroborated"),
        (_flow(src="10.0.9.9"), "logged_uncorroborated"),
    ],
)
def test_exfiltration_is_confirmed_only_by_a_matching_flow(flow, status) -> None:
    upload = _upload()
    events = [upload] + ([flow] if flow else [])
    result = assess_exfiltration(chain=[upload], events=events, networks=NETWORKS)
    assert result.status == status
    assert result.citations


def test_live_pack_reports_an_uncorroborated_upload() -> None:
    incident = build_investigation(user_id="unit-exfil").incidents[0]
    assert incident.exfiltration is not None
    assert incident.exfiltration.status == ExfiltrationStatus.LOGGED_UNCORROBORATED
    assert [cite.ref_id for cite in incident.exfiltration.citations] == ["EVT-0238"]
    assert overclaims_exfiltration("Exfiltration is confirmed.", incident)
    assert not overclaims_exfiltration("Exfiltration is logged but unconfirmed.", incident)


def test_removing_the_upload_removes_the_exfiltration_claim() -> None:
    pack = load_pack_by_name()
    events = [event for event in pack.events if event.event_id != "EVT-0238"]
    networks = parse_networks(pack.metadata.get("known_internal_subnets"))
    chain = correlate_chain(events, metadata=pack.metadata).events
    result = assess_exfiltration(chain=chain, events=events, networks=networks)
    assert result.status == ExfiltrationStatus.NOT_OBSERVED
    assert result.citations == []


def test_incident_without_assessment_uses_the_gap() -> None:
    incident = Incident(incident_id="main", title="t", severity_rank=1)
    assert not overclaims_exfiltration("Exfiltration is confirmed.", incident)


def test_event_lookup_separates_incident_and_background_events() -> None:
    user = "unit-event-lookup"
    build_investigation(user_id=user)
    investigation = get_cached_api_dict(user_id=user)
    assert investigation is not None
    by_id = {event.event_id: event for event in load_pack_by_name().events}

    inside = describe_event(by_id["EVT-0222"], investigation)
    assert inside["in_incident"] is True
    assert inside["phase"] != TimelinePhase.UNMAPPED
    assert {row["detector"] for row in inside["detections"]} >= {"sigmahq", "custom"}

    outside = describe_event(by_id["EVT-0206"], investigation)
    assert outside["in_incident"] is False
    assert outside["phase"] is None
    assert outside["event"]["raw_fields"]
    assert "note" not in outside["event"]["raw_fields"]


def test_event_list_matches_the_summary_counts() -> None:
    user = "unit-event-list"
    state = build_investigation(user_id=user)
    investigation = get_cached_api_dict(user_id=user)
    assert investigation is not None
    listed = list_events(list(load_pack_by_name().events), investigation)
    overview = state.incidents[0].overview
    assert overview is not None
    assert listed["counts"]["total"] == overview.events_total == 242
    assert listed["counts"]["linked"] == overview.events_linked
    assert listed["counts"]["flagged"] == overview.events_flagged_unlinked
    by_id = {row["event_id"]: row for row in listed["events"]}
    assert by_id["EVT-0221"]["status"] == "linked"
    assert by_id["EVT-0206"]["status"] != "linked"
    assert "note" not in by_id["EVT-0206"]["search"]
    times = [row["timestamp"] for row in listed["events"]]
    assert times == sorted(times)
