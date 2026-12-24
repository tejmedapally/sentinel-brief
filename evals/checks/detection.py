"""Score the attack chain, blast radius, exfiltration status and detectors."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any


def f1(expected: Iterable[str], actual: Iterable[str]) -> tuple[float, list[str], list[str]]:
    """Return F1 plus what was missed and what was wrongly added."""
    want = {str(item).lower() for item in expected}
    got = {str(item).lower() for item in actual}
    if not want and not got:
        return 1.0, [], []
    score = 2 * len(want & got) / (len(want) + len(got))
    return score, sorted(want - got), sorted(got - want)


def run_detection_checks(*, spec: dict[str, Any], state: Any, pack: Any, report: Any) -> None:
    incident = next(i for i in state.incidents if i.incident_id == spec["incident_id"])

    def score(name: str, expected: list[str], actual: Iterable[str]) -> None:
        value, missed, extra = f1(expected, actual)
        report.add(name, value == 1.0, f"F1={value:.2f} missed={missed} extra={extra}")

    cited = {cite.ref_id for entry in incident.timeline for cite in entry.citations}
    blast = incident.blast_radius
    score("attack_chain", spec["attack_event_ids"], cited)
    score("blast_hosts", spec["hosts"], (b.value for b in blast if b.kind.value == "host"))
    score("blast_accounts", spec["accounts"], (b.value for b in blast if b.kind.value == "account"))

    exfil = incident.exfiltration
    wanted = spec["exfiltration"]
    actual_cites = sorted(cite.ref_id for cite in exfil.citations)
    report.add(
        "exfiltration_status",
        exfil.status.value == wanted["status"] and actual_cites == wanted["event_ids"],
        f"{exfil.status.value} cites={actual_cites}",
    )

    # Each rule pack must find part of the attack by itself, with no seed outside it.
    attack = set(spec["attack_event_ids"])
    for detector in ("sigmahq", "custom"):
        seeds = {d.event_id for d in state.detections if d.detector.value == detector and d.seed}
        report.add(
            f"detector:{detector}",
            bool(seeds) and seeds <= attack,
            f"seeds={len(seeds)} outside_attack={sorted(seeds - attack)}",
        )
    leads = [d for d in state.detections if d.detector.value == "outlier"]
    in_attack = sum(1 for lead in leads if lead.event_id in attack)
    report.add(
        "detector:outlier",
        bool(leads) and not any(lead.seed or lead.technique_id for lead in leads),
        f"leads={len(leads)} in_attack={in_attack} (leads only, never seeds or techniques)",
    )

    _check_upload_removed(spec=spec, pack=pack, report=report)


def _check_upload_removed(*, spec: dict[str, Any], pack: Any, report: Any) -> None:
    """Take the upload out of the logs. The exfiltration claim must go with it."""
    from sentinel_brief.correlate.chain import correlate_chain
    from sentinel_brief.correlate.entities import parse_networks
    from sentinel_brief.correlate.exfiltration import assess_exfiltration
    from sentinel_brief.correlate.timeline import build_timeline

    removed = set(spec["exfiltration"]["event_ids"])
    events = [event for event in pack.events if event.event_id not in removed]
    chain = correlate_chain(events, metadata=pack.metadata).events
    status = assess_exfiltration(
        chain=chain,
        events=events,
        networks=parse_networks(pack.metadata.get("known_internal_subnets")),
    ).status.value
    timeline = build_timeline(incident_id="main", events=chain, metadata=pack.metadata)
    phases = {entry.phase.value for entry in timeline}
    report.add(
        "perturbation:upload_removed",
        status == "not_observed" and "exfiltration" not in phases,
        f"removed={sorted(removed)} status={status} exfil_phase={'exfiltration' in phases}",
    )
