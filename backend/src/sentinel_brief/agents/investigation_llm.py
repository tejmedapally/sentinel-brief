"""Bounded Bedrock helpers for ATT&CK proposals and dossier narrative synthesis."""

from __future__ import annotations

import json
import logging
from typing import Any

from langsmith import traceable

from sentinel_brief.agents.graph import _extract_message_text, _parse_narrate_json
from sentinel_brief.attack.catalogue import get_attack_catalogue
from sentinel_brief.attack.map_findings import techniques_for_event
from sentinel_brief.attack.stix_lookup import lookup_stix_technique
from sentinel_brief.config import get_settings
from sentinel_brief.models import (
    AttackTechniqueRef,
    EvidenceEvent,
    Finding,
    TechniqueEvidencing,
    TimelineEntry,
)

logger = logging.getLogger(__name__)


def investigation_llm_enabled() -> bool:
    return bool(get_settings().investigation_llm)


@traceable(name="investigation_llm", run_type="llm")
def _invoke_json(system: str, user: str) -> dict[str, Any]:
    from langchain_aws import ChatBedrockConverse
    from langchain_core.messages import HumanMessage, SystemMessage

    settings = get_settings()
    llm = ChatBedrockConverse(
        model=settings.bedrock_model_id_light,
        region_name=settings.bedrock_region,
        temperature=0,
    )
    result = llm.invoke([SystemMessage(content=system), HumanMessage(content=user)])
    text = _extract_message_text(getattr(result, "content", result))
    parsed = _parse_narrate_json(text)
    if not isinstance(parsed, dict):
        raise TypeError("Investigation LLM did not return a JSON object")
    return parsed


def _candidate_technique_ids(
    finding: Finding,
    events_by_id: dict[str, EvidenceEvent],
    metadata: dict[str, Any] | None,
) -> set[str]:
    """Deterministic candidate IDs: cited-event Sigma/behavior hits plus parent techniques."""
    catalogue = get_attack_catalogue()
    allowed: set[str] = set()
    for cite in finding.citations:
        event = events_by_id.get(cite.ref_id)
        if event is None:
            continue
        for ref in techniques_for_event(event, catalogue, metadata=metadata):
            allowed.add(ref.technique_id)
            allowed.add(ref.technique_id.split(".", 1)[0])
    return allowed


def propose_attack_techniques(
    findings: list[Finding],
    events: list[EvidenceEvent] | None = None,
    metadata: dict[str, Any] | None = None,
) -> list[Finding]:
    """Let a bounded LLM propose extra catalogue IDs; never drop Sigma mappings."""
    if not investigation_llm_enabled() or not findings:
        return findings
    catalogue = get_attack_catalogue()
    events_by_id = {event.event_id: event for event in (events or [])}
    candidates = {
        finding.finding_id: _candidate_technique_ids(finding, events_by_id, metadata)
        for finding in findings
    }
    payload = [
        {
            "finding_id": finding.finding_id,
            "title": finding.title,
            "summary": finding.summary,
            "citations": [cite.ref_id for cite in finding.citations],
            "technique_ids": [tech.technique_id for tech in finding.attack_techniques],
            "allowed_technique_ids": sorted(candidates[finding.finding_id]),
        }
        for finding in findings
    ]
    try:
        parsed = _invoke_json(
            (
                "You may propose additional MITRE ATT&CK technique IDs for cited findings. "
                "Return JSON {\"proposals\": [{\"finding_id\": \"...\", \"technique_ids\": [\"Txxxx\"]}]}. "
                "Only propose IDs from allowed_technique_ids. Do not invent event IDs."
            ),
            json.dumps(payload, indent=2),
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Bounded ATT&CK proposal skipped: %s", exc)
        return findings

    by_id = {finding.finding_id: finding for finding in findings}
    for row in parsed.get("proposals") or []:
        if not isinstance(row, dict):
            continue
        finding = by_id.get(str(row.get("finding_id") or ""))
        if finding is None:
            continue
        allowed = candidates.get(finding.finding_id) or set()
        existing = {tech.technique_id for tech in finding.attack_techniques}
        extra: list[AttackTechniqueRef] = []
        for raw_tid in row.get("technique_ids") or []:
            tid = str(raw_tid).strip().upper()
            if not tid or tid in existing or tid not in allowed:
                continue
            looked = lookup_stix_technique(tid)
            rec = catalogue.get(tid)
            if looked is None or rec is None:
                continue
            extra.append(
                AttackTechniqueRef(
                    technique_id=rec.technique_id,
                    name=rec.name,
                    evidencing=TechniqueEvidencing.INFERRED,
                )
            )
            existing.add(tid)
        if extra:
            by_id[finding.finding_id] = finding.model_copy(
                update={"attack_techniques": list(finding.attack_techniques) + extra}
            )
    return [by_id[finding.finding_id] for finding in findings]


def synthesize_dossier_narratives(
    *,
    timeline: list[TimelineEntry],
    findings: list[Finding],
    incident_summary: str,
    gaps: list[Any],
) -> tuple[list[TimelineEntry], list[Finding], str]:
    """Rewrite narrative fields from deterministic cited structures. IDs stay fixed."""
    if not investigation_llm_enabled():
        return timeline, findings, incident_summary
    payload = {
        "incident_summary": incident_summary,
        "timeline": [
            {
                "order": entry.order,
                "phase": entry.phase.value,
                "summary": entry.summary,
                "executive_summary": entry.executive_summary,
                "citations": [
                    {
                        "event_id": cite.ref_id,
                        "source": cite.source_type.value if cite.source_type else None,
                        "timestamp": cite.timestamp.isoformat(),
                    }
                    for cite in entry.citations
                ],
            }
            for entry in timeline
        ],
        "findings": [
            {
                "finding_id": finding.finding_id,
                "title": finding.title,
                "summary": finding.summary,
            }
            for finding in findings
        ],
        "gaps": [
            {"gap_id": gap.gap_id, "description": gap.description}
            for gap in gaps
        ],
    }
    try:
        parsed = _invoke_json(
            (
                "Compile the investigation dossier narrative. Return JSON with "
                "incident_summary, timeline[{order, summary, executive_summary}], "
                "and findings[{finding_id, title, summary}]. "
                "Keep every phase and finding_id unchanged. "
                "Write timeline summaries as short analyst-facing sentences: "
                "name the host, account, and observed behaviour. "
                "Do not paste ISO timestamps or [source | timestamp | EVT-ID] tags "
                "into the prose; those citations stay on the structured citation lists. "
                "If a gap says egress is unconfirmed, do not claim confirmed exfiltration."
            ),
            json.dumps(payload, indent=2, default=str),
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Dossier LLM synthesis skipped: %s", exc)
        return timeline, findings, incident_summary

    timeline_by_order = {entry.order: entry for entry in timeline}
    for row in parsed.get("timeline") or []:
        if not isinstance(row, dict):
            continue
        try:
            order = int(row.get("order"))
        except (TypeError, ValueError):
            continue
        entry = timeline_by_order.get(order)
        if entry is None:
            continue
        summary = str(row.get("summary") or entry.summary).strip() or entry.summary
        executive = (
            str(row.get("executive_summary") or entry.executive_summary).strip()
            or entry.executive_summary
        )
        timeline_by_order[order] = entry.model_copy(
            update={"summary": summary, "executive_summary": executive}
        )
    finding_by_id = {finding.finding_id: finding for finding in findings}
    for row in parsed.get("findings") or []:
        if not isinstance(row, dict):
            continue
        finding = finding_by_id.get(str(row.get("finding_id") or ""))
        if finding is None:
            continue
        finding_by_id[finding.finding_id] = finding.model_copy(
            update={
                "title": str(row.get("title") or finding.title).strip() or finding.title,
                "summary": str(row.get("summary") or finding.summary).strip()
                or finding.summary,
            }
        )
    summary = str(parsed.get("incident_summary") or incident_summary).strip() or incident_summary
    return (
        [timeline_by_order[entry.order] for entry in timeline],
        [finding_by_id[finding.finding_id] for finding in findings],
        summary,
    )
