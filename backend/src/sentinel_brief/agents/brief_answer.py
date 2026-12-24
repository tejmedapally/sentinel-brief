"""Compact overview chat answers and steer the user to the matching UI panel."""

from __future__ import annotations

import re

from sentinel_brief.agents.intent import infer_panel_focus
from sentinel_brief.models import (
    AttackTechniqueRef,
    BlastKind,
    Citation,
    Incident,
    InvestigationState,
    TimelineEntry,
    UserRole,
)

_NUMBERED_ITEM_RE = re.compile(r"(?m)^\s*\d+\.\s+")
_EVENT_ID_RE = re.compile(r"\bEVT-\d+\b")
_LINEAGE_RE = re.compile(r"Notable process lineage:\s*(.+)$", re.IGNORECASE)
_LINEAGE_SHOWS_RE = re.compile(
    r"Process lineage shows\s*(.+?)(?:, indicating|\s*\[|$)",
    re.IGNORECASE,
)
_SCOPE_RE = re.compile(r"involving (.+?) \(", re.IGNORECASE)

_OVERVIEW_TOKENS = (
    "walk me through",
    "full attack timeline",
    "attack timeline",
    "which mitre",
    "which att&ck",
    "list them",
    "which user accounts",
    "which internal hosts",
    "blast radius",
    "gaps in our log coverage",
    "coverage gaps",
    "executive summary",
    "board briefing",
)


def looks_like_dump(message: str) -> bool:
    numbered = len(_NUMBERED_ITEM_RE.findall(message))
    event_ids = len(set(_EVENT_ID_RE.findall(message)))
    return numbered >= 4 or event_ids >= 5 or len(message) > 520


def is_overview_question(question: str) -> bool:
    text = question.strip().lower()
    return any(token in text for token in _OVERVIEW_TOKENS)


def _is_timeline_walkthrough(question: str) -> bool:
    text = question.strip().lower()
    return any(
        token in text
        for token in ("walk me through", "full attack timeline", "attack timeline")
    )


def classify_brief_kind(question: str) -> str | None:
    """Return the compact-answer kind for a question, or None to keep the model text."""
    text = question.strip().lower()
    if "contain" in text or "2 hours" in text:
        return "containment"
    if _is_timeline_walkthrough(text):
        return "overview"
    if "initial access vector" in text or "initial access" in text:
        return "initial_access"
    if "exfil" in text:
        return "exfiltration"
    if any(
        token in text
        for token in ("executive summary", "board briefing", "3-sentence")
    ):
        return "executive"
    if is_overview_question(text):
        return "overview"
    return None


def _unique_citations(citations: list[Citation], limit: int = 2) -> list[Citation]:
    seen: set[str] = set()
    out: list[Citation] = []
    for cite in citations:
        if cite.ref_id in seen:
            continue
        seen.add(cite.ref_id)
        out.append(cite)
        if len(out) >= limit:
            break
    return out


def _cite_text(citations: list[Citation]) -> str:
    return ", ".join(cite.ref_id for cite in citations)


def _hosts(incident: Incident) -> list[str]:
    return [item.value for item in incident.blast_radius if item.kind == BlastKind.HOST]


def _hosts_in_evidence_order(incident: Incident) -> list[str]:
    """Hosts ordered by first cited timestamp, not alphabetical blast inventory."""
    ranked: list[tuple[str, str]] = []
    for item in incident.blast_radius:
        if item.kind != BlastKind.HOST:
            continue
        stamps = [cite.timestamp.isoformat() for cite in item.citations if cite.timestamp]
        first = min(stamps) if stamps else ""
        ranked.append((first, item.value))
    ranked.sort(key=lambda pair: (pair[0], pair[1]))
    return [host for _, host in ranked]


def _join_names(values: list[str]) -> str:
    if not values:
        return ""
    if len(values) == 1:
        return values[0]
    if len(values) == 2:
        return f"{values[0]} and {values[1]}"
    return f"{', '.join(values[:-1])}, and {values[-1]}"


def _accounts(incident: Incident) -> list[str]:
    return [item.value for item in incident.blast_radius if item.kind == BlastKind.ACCOUNT]


def _techniques(incident: Incident) -> list[str]:
    seen: list[str] = []
    for finding in incident.findings:
        for tech in finding.attack_techniques:
            if tech.technique_id not in seen:
                seen.append(tech.technique_id)
    return seen


def _gap(incident: Incident, gap_id: str):
    return next((gap for gap in incident.gaps if gap.gap_id == gap_id), None)


def _gap_clause(incident: Incident) -> str:
    if _gap(incident, "GAP-EXFIL-EGRESS") is not None:
        return " External egress is unconfirmed because of GAP-EXFIL-EGRESS."
    if incident.gaps:
        return f" Coverage is limited by {incident.gaps[0].gap_id}."
    return ""


def _mapped_phases(incident: Incident) -> list[TimelineEntry]:
    return [entry for entry in incident.timeline if entry.phase.value != "unmapped"]


def _phase_entry(incident: Incident, phase: str) -> TimelineEntry | None:
    return next((entry for entry in incident.timeline if entry.phase.value == phase), None)


def _lineage(entry: TimelineEntry) -> str:
    executive = entry.executive_summary or ""
    match = _LINEAGE_RE.search(executive)
    if match:
        return match.group(1).strip().rstrip(".")
    match = _LINEAGE_SHOWS_RE.search(entry.summary or "")
    if match:
        return match.group(1).strip().rstrip(".")
    return ""


def _scope(entry: TimelineEntry) -> str:
    match = _SCOPE_RE.search(entry.executive_summary or "")
    if match:
        return match.group(1).strip()
    return ""


def _phase_techniques(incident: Incident, entry: TimelineEntry) -> list[AttackTechniqueRef]:
    cite_ids = {cite.ref_id for cite in entry.citations}
    seen: list[AttackTechniqueRef] = []
    known: set[str] = set()
    for finding in incident.findings:
        if not any(cite.ref_id in cite_ids for cite in finding.citations):
            continue
        for tech in finding.attack_techniques:
            if tech.technique_id in known:
                continue
            known.add(tech.technique_id)
            seen.append(tech)
    return seen


def _timeline_citations(incident: Incident) -> list[Citation]:
    cites: list[Citation] = []
    if incident.timeline:
        cites.extend(incident.timeline[0].citations[:1])
        cites.extend(incident.timeline[-1].citations[:1])
    return _unique_citations(cites)


def _panel_citations(incident: Incident, focus: str) -> list[Citation]:
    if focus == "blast_radius":
        cites = [cite for item in incident.blast_radius for cite in item.citations]
        return _unique_citations(cites)
    if focus == "attack":
        cites = [cite for finding in incident.findings for cite in finding.citations]
        return _unique_citations(cites)
    return _timeline_citations(incident)


def _brief_citations(incident: Incident, kind: str, focus: str) -> list[Citation]:
    if kind == "initial_access":
        entry = _phase_entry(incident, "initial_access") or (
            _mapped_phases(incident)[0] if _mapped_phases(incident) else None
        )
        if entry is not None:
            return _unique_citations(list(entry.citations[:1]))
    if kind == "exfiltration":
        cites: list[Citation] = []
        collection = _phase_entry(incident, "collection")
        exfil = _phase_entry(incident, "exfiltration")
        if collection is not None:
            cites.extend(collection.citations[:1])
        if exfil is not None:
            cites.extend(exfil.citations[:1])
        if cites:
            return _unique_citations(cites)
    if kind == "executive":
        cites: list[Citation] = []
        mapped = _mapped_phases(incident)
        if mapped:
            cites.extend(mapped[0].citations[:1])
        exfil = _phase_entry(incident, "exfiltration")
        if exfil is not None:
            cites.extend(exfil.citations[:1])
        elif incident.timeline:
            cites.extend(incident.timeline[-1].citations[:1])
        if cites:
            return _unique_citations(cites)
    return _panel_citations(incident, focus)


def _containment_message(incident: Incident, cite_text: str) -> str:
    hosts = _hosts(incident)
    accounts = _accounts(incident)
    host_text = ", ".join(hosts) if hosts else "the cited hosts"
    account_text = ", ".join(accounts) if accounts else "the cited accounts"
    return (
        f"In the next 2 hours, isolate {host_text} and reset {account_text}. "
        f"Open the Blast panel for the cited hosts and accounts ({cite_text})."
    )


def _initial_access_message(
    *,
    incident: Incident,
    role: UserRole,
    cite_text: str,
) -> str:
    confirmed = _phase_entry(incident, "initial_access")
    access_gap = _gap(incident, "GAP-INITIAL-ACCESS")
    if confirmed is not None:
        scope = _scope(confirmed)
        evidence = confirmed.executive_summary or confirmed.summary
        lead = (
            f"Initial access is evidenced on the cited chronology"
            f"{f' ({scope})' if scope else ''}."
        )
        return (
            f"{lead} {evidence} "
            f"Open Attack Brief → Chronology for the supporting evidence ({cite_text})."
        )

    earliest = _mapped_phases(incident)[0] if _mapped_phases(incident) else None
    gap_bit = (
        f" {access_gap.gap_id} means the delivery vector is not present in the cited logs."
        if access_gap is not None
        else " No initial-access phase is evidenced in the reconstructed timeline."
    )
    if earliest is None:
        return (
            f"Initial access is unconfirmed.{gap_bit} "
            f"Open Attack Brief → Chronology for the cited path ({cite_text})."
        )

    phase_name = earliest.phase.value.replace("_", " ")
    scope = _scope(earliest)
    lineage = _lineage(earliest)
    techniques = _phase_techniques(incident, earliest)
    tech_bit = ""
    if techniques:
        tech = techniques[0]
        tech_bit = f" Mapped technique {tech.technique_id} ({tech.name}) sits on that phase."
    lineage_bit = f", with {lineage}" if lineage else ""
    scope_bit = f" involving {scope}" if scope else ""
    if role == UserRole.CISO:
        evidence = (
            f"Earliest cited activity is {phase_name}{scope_bit}{lineage_bit}."
        )
    else:
        evidence = (
            f"The earliest cited activity is {phase_name}{scope_bit}{lineage_bit}."
            f"{tech_bit}"
        )
    return (
        f"Initial access is unconfirmed.{gap_bit} {evidence} "
        f"Open Attack Brief → Chronology for the supporting evidence ({cite_text})."
    )


def _exfiltration_message(*, incident: Incident, cite_text: str) -> str:
    collection = _phase_entry(incident, "collection")
    exfil = _phase_entry(incident, "exfiltration")
    parts: list[str] = []
    if collection is not None:
        scope = _scope(collection)
        lineage = _lineage(collection)
        when = collection.citations[0].timestamp.strftime("%Y-%m-%d %H:%M UTC")
        lineage_bit = f" ({lineage})" if lineage else ""
        scope_bit = f" involving {scope}" if scope else ""
        parts.append(
            f"Collection is cited{scope_bit} at {when}{lineage_bit}."
        )
        parts.append("The specific files accessed are not named in the mapped events.")
    if exfil is not None:
        scope = _scope(exfil)
        when = exfil.citations[0].timestamp.strftime("%Y-%m-%d %H:%M UTC")
        scope_bit = f" involving {scope}" if scope else ""
        parts.append(f"A cloud upload is cited{scope_bit} at {when}.")
    else:
        parts.append("No exfiltration phase is evidenced in the reconstructed timeline.")
    gap_bit = _gap_clause(incident).strip()
    if gap_bit:
        parts.append(gap_bit)
    body = " ".join(parts)
    return (
        f"{body} Open Attack Brief → Chronology for the collection and exfiltration "
        f"evidence ({cite_text})."
    )


def _phase_host(entry: TimelineEntry | None, known_hosts: list[str] | None = None) -> str:
    if entry is None:
        return ""
    blob = f"{_scope(entry)} {entry.executive_summary} {entry.summary}"
    for host in known_hosts or []:
        if host and host in blob:
            return host
    match = re.search(r"\b(?:on|from) ([A-Z0-9][A-Z0-9._-]*)", blob)
    return match.group(1) if match else ""


def _executive_message(*, incident: Incident, role: UserRole) -> str:
    """Three board-facing sentences from cited hosts, phases, and gaps."""
    hosts = _hosts_in_evidence_order(incident) or _hosts(incident)
    accounts = _accounts(incident)
    host_text = _join_names(hosts) if hosts else "the cited hosts"
    account_text = _join_names(accounts) if accounts else "the cited accounts"
    mapped = _mapped_phases(incident)
    first = mapped[0] if mapped else None
    first_phase = first.phase.value.replace("_", " ") if first is not None else "the opening phase"
    last_phase = (
        mapped[-1].phase.value.replace("_", " ") if mapped else "the last observed phase"
    )
    earliest_host = hosts[0] if hosts else "the first cited host"

    if role == UserRole.CISO:
        sentence_one = f"Account {account_text} is cited on hosts {host_text}."
    else:
        sentence_one = (
            f"Account {account_text} is cited on hosts {host_text}, "
            f"starting with {first_phase} on {earliest_host}."
        )

    notable = [
        phase
        for phase in ("lateral movement", "discovery", "collection")
        if _phase_entry(incident, phase.replace(" ", "_")) is not None
    ]
    path_bit = _join_names(notable) if notable else last_phase
    exfil = _phase_entry(incident, "exfiltration")
    upload_host = _phase_host(exfil, hosts) or earliest_host
    if exfil is not None:
        sentence_two = (
            f"The cited ATT&CK path continues through {path_bit}, "
            f"then a cloud upload from {upload_host}."
        )
    else:
        sentence_two = f"The cited ATT&CK path continues through {path_bit}."

    uncertainty: list[str] = []
    if _gap(incident, "GAP-INITIAL-ACCESS") is not None:
        uncertainty.append(
            "initial access is unconfirmed because the delivery vector is not in the cited logs"
        )
    if _gap(incident, "GAP-EXFIL-EGRESS") is not None:
        uncertainty.append(
            "external egress is not confirmed because matching network telemetry is absent"
        )
    elif incident.gaps:
        uncertainty.append(f"confidence is limited by {incident.gaps[0].gap_id}")
    if uncertainty:
        sentence_three = uncertainty[0].capitalize()
        if len(uncertainty) > 1:
            sentence_three += f", and {uncertainty[1]}"
        sentence_three += "."
    else:
        sentence_three = (
            f"The reconstruction currently covers {len(mapped)} cited ATT&CK phases "
            f"from {first_phase} through {last_phase}."
        )
    return f"{sentence_one} {sentence_two} {sentence_three}"


def _overview_message(
    *,
    incident: Incident,
    role: UserRole,
    focus: str,
    cite_text: str,
) -> str:
    hosts = _hosts(incident)
    accounts = _accounts(incident)
    host_text = ", ".join(hosts) if hosts else "the cited hosts"
    account_text = ", ".join(accounts) if accounts else "the cited accounts"

    if focus == "attack":
        techniques = _techniques(incident)
        sample = ", ".join(techniques[:3]) if techniques else "the mapped techniques"
        lead = (
            f"The incident maps to {len(techniques)} ATT&CK techniques, including {sample}."
            if role == UserRole.SOC_ANALYST
            else f"ATT&CK coverage includes {sample} across the cited intrusion path."
        )
        return f"{lead} Open the ATT&CK panel for the full technique list ({cite_text})."

    if focus == "blast_radius":
        return (
            f"Blast radius covers hosts {host_text} and accounts {account_text}. "
            f"Open the Blast panel for the cited inventory ({cite_text})."
        )

    if focus == "gaps":
        gap_ids = ", ".join(gap.gap_id for gap in incident.gaps) or "the recorded gaps"
        return (
            f"Confidence is limited by coverage gaps: {gap_ids}. "
            f"Open the Gaps panel for each gap and its affected phase ({cite_text})."
        )

    mapped = _mapped_phases(incident)
    first = mapped[0].phase.value.replace("_", " ") if mapped else "the opening phase"
    last = mapped[-1].phase.value.replace("_", " ") if mapped else "the last observed phase"
    if role == UserRole.CISO:
        body = (
            f"The attack moved through {len(mapped)} ATT&CK phases, from {first} to {last}, "
            f"across hosts {host_text}."
        )
    else:
        body = (
            f"The cited path has {len(mapped)} ATT&CK phases, from {first} on {host_text} "
            f"through {last}, using account {account_text}."
        )
    return (
        f"{body}{_gap_clause(incident)} "
        f"Open Attack Brief → Chronology for the phase walkthrough ({cite_text})."
    )


def _brief_message(
    *,
    incident: Incident,
    role: UserRole,
    focus: str,
    kind: str,
) -> str:
    cites = _brief_citations(incident, kind, focus)
    cite_text = _cite_text(cites)

    if kind == "containment":
        return _containment_message(incident, cite_text)
    if kind == "initial_access":
        return _initial_access_message(incident=incident, role=role, cite_text=cite_text)
    if kind == "exfiltration":
        return _exfiltration_message(incident=incident, cite_text=cite_text)
    if kind == "executive":
        return _executive_message(incident=incident, role=role)
    return _overview_message(
        incident=incident,
        role=role,
        focus=focus,
        cite_text=cite_text,
    )


def compact_chat_answer(
    *,
    state: InvestigationState,
    incident_id: str,
    role: UserRole,
    question: str,
    message: str,
    citations: list[Citation],
) -> tuple[str, list[Citation]]:
    """Replace overview or stock-question dumps with a short cited answer and a panel link."""
    incident = next((item for item in state.incidents if item.incident_id == incident_id), None)
    if incident is None:
        return message, citations
    kind = classify_brief_kind(question)
    if kind is None:
        return message, citations
    if kind == "overview" and not (is_overview_question(question) or looks_like_dump(message)):
        return message, citations

    focus = infer_panel_focus(question) or "timeline"
    brief = _brief_message(
        incident=incident,
        role=role,
        focus=focus,
        kind=kind,
    )
    brief_citations = _brief_citations(incident, kind, focus) or citations
    return brief, brief_citations
