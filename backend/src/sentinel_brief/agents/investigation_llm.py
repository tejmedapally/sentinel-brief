"""Bedrock helper that writes the dossier's prose. Code owns every fact in it."""

from __future__ import annotations

import json
import logging
from typing import Any

from langsmith import traceable

from sentinel_brief.agents.graph import _extract_message_text, _parse_narrate_json
from sentinel_brief.config import get_settings
from sentinel_brief.guardrails.summary import summary_problem
from sentinel_brief.models import ExfiltrationAssessment, Finding, TimelineEntry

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


def synthesize_dossier_narratives(
    *,
    timeline: list[TimelineEntry],
    findings: list[Finding],
    incident_summary: str,
    gaps: list[Any],
    exfiltration: ExfiltrationAssessment | None = None,
    feedback: str | None = None,
) -> tuple[list[TimelineEntry], list[Finding], str]:
    """
    Rewrite the summary and description text only.

    Phases, titles, hosts, accounts, techniques, gaps, exfiltration status and
    citations are copied from the deterministic input, whatever the model returns.
    """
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
    if exfiltration is not None:
        payload["exfiltration"] = {
            "status": exfiltration.status.value,
            "reason": exfiltration.reason,
        }
    if feedback:
        payload["rejected_last_time_because"] = feedback
    try:
        parsed = _invoke_json(
            (
                "Compile the investigation dossier narrative. Return JSON with "
                "incident_summary, timeline[{order, summary, executive_summary}], "
                "and findings[{finding_id, summary}]. "
                "Keep every phase and finding_id unchanged. "
                "Write timeline summaries as short analyst-facing sentences: "
                "name the host, account, and observed behaviour. "
                "Do not paste ISO timestamps or [source | timestamp | EVT-ID] tags "
                "into the prose; those citations stay on the structured citation lists. "
                "incident_summary is read by a CISO: three or four short sentences in "
                "plain English, no jargon and no event IDs. Say what happened, how far "
                "it went, what may have been lost, and what is still unknown. Keep every "
                "name, number and uncertainty from the input incident_summary. "
                "Never make an action stronger than the input: memory that was read is not "
                "credentials extracted, and an upload that was logged is not data stolen. "
                "Use only facts in the input. "
                "The exfiltration status and reason are final: never claim more than they do."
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
                "summary": str(row.get("summary") or finding.summary).strip()
                or finding.summary,
            }
        )
    summary = str(parsed.get("incident_summary") or "").strip()
    problem = summary_problem(summary, source=incident_summary)
    if problem:
        logger.warning("Incident summary kept as written by code: %s", problem)
        summary = incident_summary
    return (
        [timeline_by_order[entry.order] for entry in timeline],
        [finding_by_id[finding.finding_id] for finding in findings],
        summary,
    )
