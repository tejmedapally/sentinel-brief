"""Seed detection, chain correlation, and evidence-based ATT&CK phases."""

from __future__ import annotations

from datetime import UTC, datetime

from sentinel_brief.attack.behaviors import match_behaviors
from sentinel_brief.attack.catalogue import (
    get_attack_catalogue,
    reset_attack_catalogue_cache,
)
from sentinel_brief.attack.map_findings import techniques_for_event
from sentinel_brief.attack.patterns import get_pattern_pack, reset_pattern_pack_cache
from sentinel_brief.correlate.chain import correlate_chain
from sentinel_brief.correlate.gaps import detect_coverage_gaps
from sentinel_brief.correlate.seeds import detect_seeds
from sentinel_brief.correlate.timeline import assign_phase, build_timeline
from sentinel_brief.models import EvidenceEvent, SourceType, TimelinePhase
from sentinel_brief.packs import load_pack_by_name


def setup_module() -> None:
    reset_attack_catalogue_cache()
    reset_pattern_pack_cache()


def test_catalogue_contains_enterprise_techniques() -> None:
    catalogue = get_attack_catalogue()
    assert catalogue.get("T1071.001") is not None
    assert catalogue.get("T1567.002") is not None
    assert len(catalogue.all_ids()) > 16


def test_seeds_and_chain_stay_on_the_intrusion_path() -> None:
    pack = load_pack_by_name()
    seeds = detect_seeds(pack.events, metadata=pack.metadata)
    chain = correlate_chain(pack.events, metadata=pack.metadata)
    seed_ids = {event.event_id for event in seeds}
    chain_ids = {event.event_id for event in chain.events}

    assert "EVT-0221" in seed_ids
    assert "EVT-0226" in seed_ids
    assert "EVT-0238" in seed_ids
    assert "EVT-0223" in chain_ids
    assert "EVT-0231" in chain_ids
    assert "EVT-0228" in chain_ids
    assert len(chain.events) < 40
    assert all(event.event_id in {e.event_id for e in pack.events} for event in chain.events)

    users = {
        str(event.raw_fields.get("username") or event.canonical.get("user.name"))
        for event in chain.events
        if event.raw_fields.get("username") or event.canonical.get("user.name")
    }
    assert users <= {"jdavis"}


def test_ordinary_process_create_is_not_an_execution_phase() -> None:
    pack = load_pack_by_name()
    notepad = next(
        event
        for event in pack.events
        if event.event_name == "process_create"
        and str(event.raw_fields.get("process_name") or "").lower() == "notepad.exe"
    )
    assert assign_phase(notepad, metadata=pack.metadata) == TimelinePhase.UNMAPPED


def test_encoded_powershell_maps_execution_techniques() -> None:
    pack = load_pack_by_name()
    event = next(e for e in pack.events if e.event_id == "EVT-0222")
    refs = techniques_for_event(event, get_attack_catalogue(), metadata=pack.metadata)
    ids = {ref.technique_id for ref in refs}
    assert "T1059.001" in ids
    assert "T1027" in ids
    assert assign_phase(event, metadata=pack.metadata) in {
        TimelinePhase.EXECUTION,
        TimelinePhase.DEFENSE_EVASION,
    }


def test_timeline_and_gaps_for_live_pack() -> None:
    pack = load_pack_by_name()
    chain = correlate_chain(pack.events, metadata=pack.metadata)
    timeline = build_timeline(
        incident_id="main",
        events=chain.events,
        metadata=pack.metadata,
    )
    phases = {entry.phase for entry in timeline}
    assert TimelinePhase.COMMAND_AND_CONTROL in phases
    assert TimelinePhase.CREDENTIAL_ACCESS in phases
    assert TimelinePhase.EXFILTRATION in phases
    assert len(timeline) >= 5
    by_phase = {entry.phase: [c.ref_id for c in entry.citations] for entry in timeline}
    assert by_phase[TimelinePhase.PRIVILEGE_ESCALATION] == ["EVT-0233"]
    assert "EVT-0235" in by_phase[TimelinePhase.DISCOVERY]

    gaps = detect_coverage_gaps(
        incident_id="main",
        events=pack.events,
        timeline=timeline,
        correlated_events=chain.events,
        metadata=pack.metadata,
    )
    gap_ids = {gap.gap_id for gap in gaps}
    assert "GAP-NO-EMAIL" not in gap_ids
    assert "GAP-NO-DNS" not in gap_ids
    assert "GAP-INITIAL-ACCESS" in gap_ids
    assert "GAP-TRUNCATED-COMMAND" in gap_ids
    assert "GAP-SCHEMA-LOGON" in gap_ids
    assert "GAP-EXFIL-EGRESS" in gap_ids


def _event(
    event_id: str,
    event_name: str,
    source_type: SourceType,
    **fields: object,
) -> EvidenceEvent:
    return EvidenceEvent(
        event_id=event_id,
        source_type=source_type,
        timestamp=datetime(2026, 6, 10, 12, 0, tzinfo=UTC),
        event_name=event_name,
        raw_fields=dict(fields),
    )


def test_pattern_pack_cites_known_sources() -> None:
    pack = get_pattern_pack()
    assert pack.version
    assert pack.sources
    for rule in pack.rules.values():
        assert rule.sources
        assert all(source_id in pack.sources for source_id in rule.sources)
    for name, row in pack.indicators.items():
        assert row.get("sources"), name
        assert all(source_id in pack.sources for source_id in row["sources"])


def test_expanded_office_and_alias_events_are_seeds() -> None:
    office = _event(
        "EVT-A1",
        "process_started",
        SourceType.ENDPOINT,
        parent_process="MSACCESS.EXE",
        process_name="rundll32.exe",
        command_line="rundll32.exe javascript:...",
        hostname="WKSTN-99",
        username="analyst",
    )
    encoded = _event(
        "EVT-A2",
        "process_create",
        SourceType.ENDPOINT,
        parent_process="cmd.exe",
        process_name="powershell.exe",
        command_line="powershell.exe -enco AAAA",
        hostname="WKSTN-99",
        username="analyst",
    )
    dump = _event(
        "EVT-A3",
        "process_create",
        SourceType.ENDPOINT,
        parent_process="cmd.exe",
        process_name="rundll32.exe",
        command_line="rundll32.exe C:\\Windows\\System32\\comsvcs.dll MiniDump 624 lsass.dmp full",
        hostname="WKSTN-99",
        username="analyst",
    )
    seeds = detect_seeds([office, encoded, dump], metadata={"known_internal_subnets": ["10.0.0.0/8"]})
    assert {event.event_id for event in seeds} == {"EVT-A1", "EVT-A2", "EVT-A3"}
    office_ids = {hit.technique_id for hit in match_behaviors(office)}
    assert "T1204.002" in office_ids
    assert all(hit.sources for hit in match_behaviors(office))


def test_background_office_child_and_winrm_are_not_seeds() -> None:
    slack = _event(
        "EVT-B1",
        "process_create",
        SourceType.ENDPOINT,
        parent_process="outlook.exe",
        process_name="slack.exe",
        hostname="WKSTN-08",
        username="jclark",
    )
    winrm = _event(
        "EVT-B2",
        "network_connection",
        SourceType.NETWORK,
        src_ip="10.0.2.10",
        dst_ip="10.0.1.20",
        dst_port=5985,
    )
    seeds = detect_seeds([slack, winrm], metadata={"known_internal_subnets": ["10.0.0.0/8"]})
    assert seeds == []
    winrm_ids = {hit.technique_id for hit in match_behaviors(winrm)}
    assert "T1021.006" in winrm_ids


def test_numeric_remote_logon_type_maps_lateral_movement() -> None:
    event = _event(
        "EVT-C1",
        "user_logon",
        SourceType.AUTH,
        username="analyst",
        logon_type="10",
        result="success",
        source_host="WKSTN-01",
        dest_host="FILE-SRV-02",
    )
    hits = match_behaviors(event)
    assert any(hit.rule_id == "remote-valid-account" for hit in hits)
    assert assign_phase(event) == TimelinePhase.LATERAL_MOVEMENT


def test_auth_burst_and_mass_cloud_access_become_seeds() -> None:
    failures = [
        _event(
            f"EVT-D{i}",
            "user_logon",
            SourceType.AUTH,
            username="analyst",
            result="failure",
            logon_type="network",
            source_ip="10.0.9.9",
        )
        for i in range(5)
    ]
    downloads = [
        _event(
            f"EVT-E{i}",
            "file_download",
            SourceType.CLOUD_STORAGE,
            username="analyst",
            bucket="corp-documents",
            file_name=f"file-{i}.docx",
        )
        for i in range(8)
    ]
    seeds = detect_seeds(failures + downloads)
    assert {event.event_id for event in seeds} == {
        *(event.event_id for event in failures),
        *(event.event_id for event in downloads),
    }
