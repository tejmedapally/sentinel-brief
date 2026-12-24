"""Fail-closed dossier verifier for event IDs and ATT&CK technique IDs."""

from __future__ import annotations

import re
from collections.abc import Sequence

from sentinel_brief.attack.catalogue import AttackCatalogue, get_attack_catalogue
from sentinel_brief.guardrails.exfiltration import overclaims_exfiltration
from sentinel_brief.ingest import EvidencePack
from sentinel_brief.models import Incident, OverviewPoint

_INLINE_EVENT_RE = re.compile(r"\bEVT-\d+\b")
_INLINE_TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


class DossierVerifyError(ValueError):
    """Raised when the investigation dossier cites missing or invented evidence."""


def _overview_points(incident: Incident) -> list[OverviewPoint]:
    view = incident.overview
    if view is None:
        return []
    return [*view.severity_reasons, *view.actions, *view.decisions, *view.open_questions]


def _walk_texts(incident: Incident) -> list[str]:
    texts = [incident.title, incident.summary]
    for entry in incident.timeline:
        texts.append(entry.summary)
        texts.append(entry.executive_summary)
    for finding in incident.findings:
        texts.append(finding.title)
        texts.append(finding.summary)
        texts.append(finding.confidence_reason)
    for gap in incident.gaps:
        texts.append(gap.description)
    for point in _overview_points(incident):
        texts.extend((point.title, point.detail))
    return [text for text in texts if text]


def verify_dossier(
    *,
    pack: EvidencePack,
    incidents: Sequence[Incident],
    catalogue: AttackCatalogue | None = None,
) -> None:
    """
    Validate that every cited event and technique exists in the pack/catalogue.

    Fail closed: invented EVT IDs or T-IDs raise DossierVerifyError.
    """
    cat = catalogue or get_attack_catalogue()
    event_ids = {event.event_id for event in pack.events}
    catalogue_ids = cat.all_ids()

    for incident in incidents:
        citations = []
        for entry in incident.timeline:
            citations.extend(entry.citations)
        for finding in incident.findings:
            citations.extend(finding.citations)
            for tech in finding.attack_techniques:
                tid = str(tech.technique_id).strip().upper()
                if tid not in catalogue_ids:
                    raise DossierVerifyError(
                        f"Dossier technique {tid} is not in the local ATT&CK catalogue"
                    )
        for item in incident.blast_radius:
            citations.extend(item.citations)
        if incident.exfiltration is not None:
            citations.extend(incident.exfiltration.citations)
        for point in _overview_points(incident):
            citations.extend(point.citations)

        for cite in citations:
            if cite.ref_type.value != "event" or cite.ref_id not in event_ids:
                raise DossierVerifyError(
                    f"Dossier citation {cite.ref_type.value}:{cite.ref_id} "
                    "is not in the evidence pack"
                )

        for text in _walk_texts(incident):
            for eid in sorted(set(_INLINE_EVENT_RE.findall(text))):
                if eid not in event_ids:
                    raise DossierVerifyError(
                        f"Dossier prose cites {eid}, which is not in the evidence pack"
                    )
            for tid in sorted(set(_INLINE_TECH_RE.findall(text))):
                if tid not in catalogue_ids:
                    raise DossierVerifyError(
                        f"Dossier prose cites {tid}, which is not in the local ATT&CK catalogue"
                    )

        claims = [incident.summary]
        claims.extend(
            f"{entry.summary} {entry.executive_summary}"
            for entry in incident.timeline
            if entry.phase.value == "exfiltration"
        )
        claims.extend(finding.summary for finding in incident.findings)
        if any(overclaims_exfiltration(text, incident) for text in claims):
            raise DossierVerifyError(
                "Dossier claims confirmed exfiltration, but the assessed status is not confirmed"
            )
