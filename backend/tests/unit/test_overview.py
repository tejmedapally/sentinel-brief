"""The Summary page: counts, severity, shared actions and the summary guard."""

from __future__ import annotations

import pytest

from sentinel_brief.agents.brief_answer import _containment_answer
from sentinel_brief.agents.overview import build_overview, plain_summary
from sentinel_brief.correlate.build import build_investigation
from sentinel_brief.guardrails.summary import summary_problem
from sentinel_brief.models import Incident, InvestigationState, Severity, UserRole
from sentinel_brief.packs import load_pack_by_name


@pytest.fixture
def state() -> InvestigationState:
    return build_investigation(user_id="unit-overview")


@pytest.fixture
def incident(state) -> Incident:
    return state.incidents[0]


def _keep_only(incident: Incident, event_ids: set[str]) -> Incident:
    """The same incident as if only these events had been correlated."""

    def trim(rows):
        kept = []
        for row in rows:
            cites = [cite for cite in row.citations if cite.ref_id in event_ids]
            if cites:
                kept.append(row.model_copy(update={"citations": cites}))
        return kept

    return incident.model_copy(
        update={
            "timeline": trim(incident.timeline),
            "findings": trim(incident.findings),
            "blast_radius": trim(incident.blast_radius)[:1],
            "exfiltration": None,
            "gaps": [],
        }
    )


def test_event_counts_add_up(state, incident) -> None:
    view = incident.overview
    linked = {c.ref_id for entry in incident.timeline for c in entry.citations}
    flagged = {row.event_id for row in state.detections}
    assert (view.events_total, view.events_linked) == (242, 22)
    assert view.events_flagged_unlinked == len(flagged - linked)
    assert sum(source.total for source in view.sources) == view.events_total
    assert sum(source.linked for source in view.sources) == view.events_linked


def test_live_incident_is_critical_without_claiming_theft(incident) -> None:
    view = incident.overview
    assert view.severity == Severity.CRITICAL
    assert view.headline == "Attacker reached 3 systems and may have taken 2.47 GB of data"
    assert "not confirmed" in incident.summary
    assert "do not show how the attacker got in" in incident.summary
    assert all(reason.citations for reason in view.severity_reasons)


def test_severity_drops_with_the_evidence(incident) -> None:
    events = load_pack_by_name().events
    memory_only = build_overview(_keep_only(incident, {"EVT-0221", "EVT-0226"}), events, [])
    assert memory_only.severity == Severity.MEDIUM
    assert memory_only.data_uploaded is None
    assert len(memory_only.decisions) == 1
    first_only = build_overview(_keep_only(incident, {"EVT-0221"}), events, [])
    assert first_only.severity == Severity.LOW
    assert first_only.severity_reasons == []


def test_no_attack_gives_no_overview() -> None:
    empty = Incident(incident_id="main", title="t", severity_rank=1)
    assert build_overview(empty, load_pack_by_name().events, []) is None
    assert "No events" in plain_summary(empty, {})


def test_page_and_chat_give_the_same_cited_actions(incident) -> None:
    events = {event.event_id: event for event in load_pack_by_name().events}
    answer, cites = _containment_answer(incident, UserRole.SOC_ANALYST, events)
    actions = incident.overview.actions
    assert len(actions) == 7
    for action in actions:
        assert action.citations
        assert action.detail.rstrip(".") in answer
        assert {c.ref_id for c in action.citations} <= {c.ref_id for c in cites}


def test_every_gap_becomes_one_question(incident) -> None:
    assert len(incident.overview.open_questions) == len(incident.gaps)


@pytest.mark.parametrize(
    ("rewrite", "accepted"),
    [
        ("jdavis was used on WKSTN-07. A 2.47 GB upload is not confirmed.", True),
        ("jdavis was used on WKSTN-07. A 2.47 GB file was stolen.", False),
        ("jdavis was used on WKSTN-99. The upload is not confirmed.", False),
        ("A 9.9 GB upload is not confirmed.", False),
        ("A phishing email started it. The upload is not confirmed.", False),
        ("The attacker extracted credentials. The upload is not confirmed.", False),
        ("", False),
    ],
)
def test_summary_rewrite_must_stay_inside_its_source(incident, rewrite, accepted) -> None:
    source = plain_summary(
        incident, {event.event_id: event for event in load_pack_by_name().events}
    )
    assert (summary_problem(rewrite, source=source) is None) is accepted
