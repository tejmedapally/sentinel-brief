"""Compact overview chat answers and steer the user to the matching UI panel."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import PureWindowsPath

from sentinel_brief.agents.intent import infer_panel_focus
from sentinel_brief.correlate.entities import event_hosts, event_users, field_text
from sentinel_brief.models import (
    AttackTechniqueRef,
    BlastKind,
    Citation,
    EvidenceEvent,
    ExfiltrationStatus,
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
        if any(token in text for token in ("which mitre", "which att&ck", "list them")):
            return "techniques"
        if "which user accounts" in text:
            return "accounts"
        if "which internal hosts" in text:
            return "lateral"
        if "blast radius" in text:
            return "blast"
        if "gaps in our log coverage" in text or "coverage gaps" in text:
            return "gaps"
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


EventIndex = Mapping[str, EvidenceEvent]


def _citation_index(incident: Incident) -> dict[str, Citation]:
    index: dict[str, Citation] = {}
    for entry in incident.timeline:
        for cite in entry.citations:
            index.setdefault(cite.ref_id, cite)
    for finding in incident.findings:
        for cite in finding.citations:
            index.setdefault(cite.ref_id, cite)
    for item in incident.blast_radius:
        for cite in item.citations:
            index.setdefault(cite.ref_id, cite)
    return index


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _clock(value: datetime) -> str:
    return f"{_utc(value).strftime('%H:%M')} UTC"


def _day(value: datetime) -> str:
    stamp = _utc(value)
    return f"{stamp.strftime('%b')} {stamp.day}, {stamp.year}"


def _cited_events(incident: Incident, events: EventIndex) -> list[EvidenceEvent]:
    """Only events the incident already cites, so every detail stays traceable."""
    found = [events[ref] for ref in _citation_index(incident) if ref in events]
    return sorted(found, key=lambda event: (_utc(event.timestamp), event.event_id))


def _entry_events(entry: TimelineEntry | None, events: EventIndex) -> list[EvidenceEvent]:
    if entry is None:
        return []
    found = [events[cite.ref_id] for cite in entry.citations if cite.ref_id in events]
    return sorted(found, key=lambda event: (_utc(event.timestamp), event.event_id))


def _host_of(event: EvidenceEvent) -> str:
    hosts = event_hosts(event)
    return hosts[0] if hosts else ""


def reads_password_memory(event: EvidenceEvent) -> bool:
    """lsass.exe holds logon credentials, so reading its memory exposes them."""
    return (
        event.event_name == "process_access"
        and "lsass" in field_text(event, "target_process").lower()
    )


def _basename(path: str) -> str:
    return PureWindowsPath(path.replace("/", "\\")).name if path else ""


def _size(raw: str) -> str:
    try:
        size = int(raw)
    except (TypeError, ValueError):
        return ""
    if size >= 1_000_000_000:
        return f"{size / 1_000_000_000:.2f} GB"
    if size >= 1_000_000:
        return f"{size / 1_000_000:.1f} MB"
    return f"{size:,} bytes"


def _short_command(command: str, limit: int = 60) -> str:
    text = " ".join(command.split())
    return text if len(text) <= limit else f"{text[: limit - 1]}…"


def _describe_event(event: EvidenceEvent, *, technical: bool = True) -> str:
    """One readable clause per event, built only from that event's own fields."""
    name = event.event_name
    process = field_text(event, "process_name")
    parent = field_text(event, "parent_process")
    if name in {"process_create", "process_start"}:
        lineage = f"{parent} → {process}" if parent and process else process or parent
        command = field_text(event, "command_line")
        if technical and command and command.lower() != process.lower():
            return f"{lineage} ran `{_short_command(command)}`"
        return lineage or "process started"
    if name == "process_access":
        return f"{process} accessed {field_text(event, 'target_process')} memory"
    if name == "network_connection":
        dst = field_text(event, "dst_host") or field_text(event, "dst_ip")
        port = field_text(event, "dst_port")
        src = field_text(event, "src_host") or field_text(event, "src_ip")
        return f"{src} connected to {dst}{f':{port}' if port else ''}"
    if name == "user_logon":
        logon = field_text(event, "logon_type")
        return (
            f"{field_text(event, 'username')} {logon + ' ' if logon else ''}logon from "
            f"{field_text(event, 'source_host')} to {field_text(event, 'dest_host')}"
        )
    if name == "user_logoff":
        return (
            f"{field_text(event, 'username')} logged off "
            f"({field_text(event, 'source_host')} → {field_text(event, 'dest_host')})"
        )
    if name == "service_create":
        return f"service {field_text(event, 'service_name')} created"
    if name == "service_delete":
        return f"service {field_text(event, 'service_name')} deleted"
    if name == "file_create":
        size = _size(field_text(event, "file_size_bytes"))
        return f"{field_text(event, 'file_path')} written{f' ({size})' if size else ''}"
    if name == "file_delete":
        return f"{field_text(event, 'file_path')} deleted"
    if name == "file_upload":
        size = _size(field_text(event, "file_size_bytes"))
        owner = field_text(event, "bucket_owner").lower()
        owner_bit = "externally owned " if owner == "external" else f"{owner}-owned " if owner else ""
        return (
            f"{field_text(event, 'file_name')}{f' ({size})' if size else ''} uploaded to "
            f"{owner_bit}bucket {field_text(event, 'bucket')}"
        )
    return name.replace("_", " ")


def _phase_title(entry: TimelineEntry) -> str:
    return entry.phase.value.replace("_", " ").capitalize()


def _refs(cites: list[Citation]) -> str:
    return ", ".join(cite.ref_id for cite in cites)


def _cites_for(incident: Incident, event_ids: list[str], limit: int = 12) -> list[Citation]:
    index = _citation_index(incident)
    return _unique_citations([index[eid] for eid in event_ids if eid in index], limit=limit)


def _timeline_walkthrough(
    incident: Incident, role: UserRole, events: EventIndex
) -> tuple[str, list[Citation]]:
    mapped = _mapped_phases(incident)
    technical = role == UserRole.SOC_ANALYST
    accounts = _join_names(_accounts(incident)) or "the cited accounts"
    lines: list[str] = []
    used: list[str] = []
    for entry in mapped:
        entry_events = _entry_events(entry, events)
        first = entry_events[0] if entry_events else None
        cite = entry.citations[0]
        when = _clock(cite.timestamp)
        if first is None:
            lines.append(f"- {when} {_phase_title(entry)} ({cite.ref_id})")
        else:
            host = field_text(first, "dest_host") or _host_of(first)
            more = len(entry.citations) - 1
            more_bit = f", +{more} more" if more > 0 else ""
            lines.append(
                f"- {when} {_phase_title(entry)}{f' on {host}' if host else ''}: "
                f"{_describe_event(first, technical=technical)} ({first.event_id}{more_bit})"
            )
        used.append(cite.ref_id)

    chain = _cited_events(incident, events)
    day = _day(mapped[0].citations[0].timestamp) if mapped else ""
    lead = (
        f"Reconstructed path for account {accounts} across {len(mapped)} ATT&CK phases"
        f"{f' on {day}' if day else ''}:"
    )
    tail: list[str] = []
    if chain:
        last = chain[-1]
        tail.append(
            f"Last observed activity: {_clock(last.timestamp)}, "
            f"{_describe_event(last, technical=technical)} ({last.event_id})."
        )
        used.append(last.event_id)
    if _gap(incident, "GAP-INITIAL-ACCESS") is not None:
        tail.append(
            "Initial access is unconfirmed (GAP-INITIAL-ACCESS): the timeline starts at "
            "the first execution, not at a delivery event."
        )
    if _gap(incident, "GAP-EXFIL-EGRESS") is not None:
        tail.append("External egress is unconfirmed (GAP-EXFIL-EGRESS).")
    tail.append("Open Attack Brief → Chronology for every cited event per phase.")
    message = "\n".join([lead, *lines, "", " ".join(tail)])
    return message, _cites_for(incident, used)


def _techniques_answer(incident: Incident) -> tuple[str, list[Citation]]:
    seen: set[str] = set()
    lines: list[str] = []
    used: list[str] = []
    for entry in incident.timeline:
        fresh = [
            tech
            for tech in _phase_techniques(incident, entry)
            if tech.technique_id not in seen
        ]
        if not fresh:
            continue
        seen.update(tech.technique_id for tech in fresh)
        listed = "; ".join(f"{tech.technique_id} {tech.name}" for tech in fresh)
        lines.append(f"- {_phase_title(entry)}: {listed} ({entry.citations[0].ref_id})")
        used.append(entry.citations[0].ref_id)
    leftovers = [
        tech
        for finding in incident.findings
        for tech in finding.attack_techniques
        if tech.technique_id not in seen
    ]
    if leftovers:
        unique = {tech.technique_id: tech for tech in leftovers}
        lines.append(
            "- Other: " + "; ".join(f"{tid} {tech.name}" for tid, tech in unique.items())
        )
        seen.update(unique)
    lead = f"{len(seen)} ATT&CK techniques are mapped from cited events, grouped by phase:"
    tail = (
        "Each technique is tied to the event that evidences it; open the ATT&CK panel "
        "for direct vs inferred evidencing."
    )
    return "\n".join([lead, *lines, "", tail]), _cites_for(incident, used)


def _first_seen(item_citations: list[Citation]) -> Citation | None:
    if not item_citations:
        return None
    return min(item_citations, key=lambda cite: _utc(cite.timestamp))


def _accounts_answer(incident: Incident, events: EventIndex) -> tuple[str, list[Citation]]:
    accounts = _accounts(incident)
    chain = _cited_events(incident, events)
    used: list[str] = []
    parts: list[str] = []
    noun = "account is" if len(accounts) == 1 else "accounts are"
    parts.append(
        f"{len(accounts)} {noun} used in the cited attack chain: {_join_names(accounts)}."
    )
    for account in accounts:
        first_by_host: dict[str, EvidenceEvent] = {}
        for event in chain:
            if account not in event_users(event):
                continue
            host = field_text(event, "dest_host") or _host_of(event)
            if host and host not in first_by_host:
                first_by_host[host] = event
        if first_by_host:
            stops = [
                f"{host} from {_clock(event.timestamp)} ({event.event_id})"
                for host, event in first_by_host.items()
            ]
            used.extend(event.event_id for event in first_by_host.values())
            parts.append(f"{account} is active on {_join_names(stops)}.")
    dumps = [
        event
        for event in chain
        if event.event_name == "process_access"
        and "lsass" in field_text(event, "target_process").lower()
    ]
    if dumps:
        dump = dumps[0]
        parts.append(
            f"{field_text(dump, 'process_name')} accessed lsass.exe on {_host_of(dump)} at "
            f"{_clock(dump.timestamp)} ({dump.event_id}), so other credentials cached on that "
            "host should be treated as exposed, although no other account appears in the "
            "cited events."
        )
        used.append(dump.event_id)
    parts.append("Open the Blast panel for each account's evidence.")
    return " ".join(parts), _cites_for(incident, used)


def _lateral_answer(incident: Incident, events: EventIndex) -> tuple[str, list[Citation]]:
    hosts = _hosts_in_evidence_order(incident) or _hosts(incident)
    chain = _cited_events(incident, events)
    if not hosts:
        return "No internal hosts are cited for this incident.", []
    foothold = hosts[0]
    used: list[str] = []
    first_on_foothold = next((e for e in chain if _host_of(e) == foothold), None)
    lead = f"Initial foothold: {foothold}"
    if first_on_foothold is not None:
        lead += f" ({_clock(first_on_foothold.timestamp)}, {first_on_foothold.event_id})"
        used.append(first_on_foothold.event_id)
    moved = hosts[1:]
    if not moved:
        return f"{lead}. No movement to another internal host is cited.", _cites_for(
            incident, used
        )
    plural = "s" if len(moved) != 1 else ""
    lines: list[str] = [
        f"{lead}. The attacker then moved to {len(moved)} internal host{plural}:"
    ]
    for host in moved:
        arrival = next(
            (e for e in chain if field_text(e, "dest_host") == host),
            None,
        ) or next((e for e in chain if host in event_hosts(e)), None)
        if arrival is None:
            lines.append(f"- {host}")
            continue
        line = (
            f"- {host} at {_clock(arrival.timestamp)}: "
            f"{_describe_event(arrival)} ({arrival.event_id})"
        )
        used.append(arrival.event_id)
        service = next(
            (
                e
                for e in chain
                if e.event_name == "service_create"
                and _host_of(e) == host
                and e.event_id != arrival.event_id
            ),
            None,
        )
        if service is not None:
            line += (
                f", then service {field_text(service, 'service_name')} was created there "
                f"at {_clock(service.timestamp)} ({service.event_id})"
            )
            used.append(service.event_id)
        lines.append(line)
    lines.append("")
    lines.append("Open the Blast panel for each host's cited evidence.")
    return "\n".join(lines), _cites_for(incident, used)


def _external_destinations(chain: list[EvidenceEvent]) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    ips: dict[str, list[str]] = {}
    buckets: dict[str, list[str]] = {}
    for event in chain:
        dst = field_text(event, "dst_ip")
        if dst:
            try:
                public = ipaddress.ip_address(dst).is_global
            except ValueError:
                public = False
            if public:
                ips.setdefault(dst, []).append(event.event_id)
        bucket = field_text(event, "bucket")
        if bucket and field_text(event, "bucket_owner").lower() == "external":
            buckets.setdefault(bucket, []).append(event.event_id)
    return ips, buckets


def _blast_answer(incident: Incident, events: EventIndex) -> tuple[str, list[Citation]]:
    used: list[str] = []
    host_bits: list[str] = []
    for idx, host in enumerate(_hosts_in_evidence_order(incident) or _hosts(incident)):
        item = next(
            (i for i in incident.blast_radius if i.kind == BlastKind.HOST and i.value == host),
            None,
        )
        first = _first_seen(item.citations) if item is not None else None
        label = "foothold, " if idx == 0 else ""
        if first is not None:
            host_bits.append(f"{host} ({label}first seen {_clock(first.timestamp)}, {first.ref_id})")
            used.append(first.ref_id)
        else:
            host_bits.append(host)
    accounts = _accounts(incident)
    host_word = "host" if len(host_bits) == 1 else "hosts"
    account_word = "account" if len(accounts) == 1 else "accounts"
    lines = [
        f"Blast radius: {len(host_bits)} {host_word} and {len(accounts)} {account_word}.",
        f"- Hosts: {', '.join(host_bits)}",
        f"- Accounts: {_join_names(accounts) or 'none cited'}",
    ]
    ips, buckets = _external_destinations(_cited_events(incident, events))
    external: list[str] = []
    for ip, ids in ips.items():
        external.append(f"IP {ip} ({len(ids)} connection{'s' if len(ids) != 1 else ''}, {ids[0]})")
        used.append(ids[0])
    for bucket, ids in buckets.items():
        external.append(f"externally owned bucket {bucket} ({ids[0]})")
        used.append(ids[0])
    if external:
        lines.append(f"- External destinations: {'; '.join(external)}")
    lines.append("")
    lines.append("Open the Blast panel for the cited inventory.")
    return "\n".join(lines), _cites_for(incident, used)


def _gaps_answer(incident: Incident) -> tuple[str, list[Citation]] | None:
    if not incident.gaps:
        return None
    cited = _citation_index(incident)
    lines = [f"Confidence is limited by {len(incident.gaps)} coverage gaps:"]
    for gap in incident.gaps:
        # Gap examples can point at background events outside the incident; the
        # verifier rejects those IDs in chat, so drop those sentences here.
        sentences = [
            part.strip().rstrip(".")
            for part in re.split(r"(?<=\.)\s+", gap.description)
            if part.strip()
        ]
        kept = [
            part
            for part in sentences
            if all(eid in cited for eid in _EVENT_ID_RE.findall(part))
        ]
        if len(kept) < len(sentences):
            kept.append("Sample events sit outside this incident and are listed in the Gaps panel")
        affects = (
            f" Limits: {', '.join(item.replace('_', ' ') for item in gap.limits_confidence_for)}."
            if gap.limits_confidence_for
            else ""
        )
        lines.append(f"- {gap.gap_id}: {'. '.join(kept)}.{affects}")
    lines.append("")
    lines.append("Open the Gaps panel for each gap and its affected phase.")
    message = "\n".join(lines)
    named = list(dict.fromkeys(_EVENT_ID_RE.findall(message)))
    return message, _cites_for(incident, named) or _timeline_citations(incident)


def _exfiltration_answer(incident: Incident, events: EventIndex) -> tuple[str, list[Citation]]:
    collection = _entry_events(_phase_entry(incident, "collection"), events)
    exfil = _entry_events(_phase_entry(incident, "exfiltration"), events)
    chain = _cited_events(incident, events)
    used: list[str] = []
    accessed: list[str] = []
    staged_names: set[str] = set()
    tool_names: set[str] = set()
    for event in collection:
        if event.event_name in {"process_create", "process_start"}:
            command = field_text(event, "command_line")
            accessed.append(
                f"- {_clock(event.timestamp)} on {_host_of(event)}: "
                f"{field_text(event, 'process_name')} ran `{command}` ({event.event_id})"
            )
            tool_names.add(_basename(field_text(event, "process_path")).lower())
        elif event.event_name == "file_create":
            accessed.append(
                f"- {_clock(event.timestamp)} on {_host_of(event)}: "
                f"{_describe_event(event)} ({event.event_id})"
            )
            staged_names.add(_basename(field_text(event, "file_path")).lower())
        used.append(event.event_id)
    uploads: list[str] = []
    for event in exfil:
        if event.event_name == "file_upload":
            agent = field_text(event, "user_agent")
            uploads.append(
                f"- {_clock(event.timestamp)} from {field_text(event, 'source_host')}: "
                f"{_describe_event(event)}{f', user agent {agent}' if agent else ''} "
                f"({event.event_id})"
            )
            staged_names.add(field_text(event, "file_name").lower())
        else:
            uploads.append(
                f"- {_clock(event.timestamp)}: {_describe_event(event)} ({event.event_id})"
            )
        used.append(event.event_id)
    cleanup = [
        event
        for event in chain
        if event.event_name == "file_delete"
        and _basename(field_text(event, "file_path")).lower() in (staged_names | tool_names)
    ]

    if not collection and not exfil:
        message = (
            "No collection or exfiltration phase is evidenced in the reconstructed timeline. "
            "Open Attack Brief → Chronology for the cited path."
        )
        return message, _timeline_citations(incident)
    egress_gap = _gap(incident, "GAP-EXFIL-EGRESS") is not None
    status = incident.exfiltration.status if incident.exfiltration else None
    lead = (
        f"Yes, exfiltration is confirmed by two sources. {incident.exfiltration.reason}"
        if status == ExfiltrationStatus.CONFIRMED
        else "Yes, the logs show data staged and uploaded off-network, but external egress is "
        "unconfirmed because no network flow matches the upload (GAP-EXFIL-EGRESS)."
        if exfil and egress_gap
        else "Outbound activity is logged by one source only, so exfiltration is unconfirmed."
        if exfil
        else "Collection is evidenced, but no exfiltration event is cited."
    )
    lines = [lead]
    if accessed:
        lines.append("What was accessed and staged:")
        lines.extend(accessed)
    if uploads:
        lines.append("Upload:")
        lines.extend(uploads)
    if cleanup:
        lines.append(
            "Cleanup: "
            + ", ".join(
                f"{_basename(field_text(e, 'file_path'))} deleted at {_clock(e.timestamp)} "
                f"({e.event_id})"
                for e in cleanup
            )
            + "."
        )
        used.extend(e.event_id for e in cleanup)
    lines.append("")
    lines.append("Open Attack Brief → Chronology for the collection and exfiltration evidence.")
    return "\n".join(lines), _cites_for(incident, used)


@dataclass(frozen=True)
class ActionStep:
    """One recommended action and the events that justify it."""

    title: str
    detail: str
    event_ids: list[str]


def containment_steps(incident: Incident, events: EventIndex) -> list[ActionStep]:
    """Ordered containment steps. The Summary page and chat both use this list."""
    chain = _cited_events(incident, events)
    hosts = _hosts_in_evidence_order(incident)
    accounts = _accounts(incident)
    steps: list[ActionStep] = []

    def first_cites(kind: BlastKind) -> list[str]:
        seen = [_first_seen(item.citations) for item in incident.blast_radius if item.kind == kind]
        return [cite.ref_id for cite in sorted(filter(None, seen), key=lambda c: c.timestamp)]

    if accounts:
        steps.append(
            ActionStep(
                f"Disable {_join_names(accounts)}",
                f"Disable {_join_names(accounts)}, revoke active sessions and tokens, and reset "
                "the password",
                first_cites(BlastKind.ACCOUNT),
            )
        )
    dump = next((e for e in chain if reads_password_memory(e)), None)
    if dump is not None:
        steps.append(
            ActionStep(
                f"Reset passwords exposed on {_host_of(dump)}",
                f"Reset credentials for every account that has logged on to {_host_of(dump)}: "
                "lsass.exe memory, which holds logon credentials, was read there",
                [dump.event_id],
            )
        )
    if hosts:
        steps.append(
            ActionStep(
                f"Isolate {_join_names(hosts)}",
                f"Isolate {_join_names(hosts)} with EDR network containment, keeping them "
                "powered on for memory capture",
                first_cites(BlastKind.HOST),
            )
        )
    ips, buckets = _external_destinations(chain)
    for ip, ids in ips.items():
        steps.append(
            ActionStep(
                f"Block {ip}",
                f"Block {ip} at the firewall and proxy; it was contacted {len(ids)} "
                f"time{'s' if len(ids) != 1 else ''}",
                ids,
            )
        )
    for bucket, ids in buckets.items():
        steps.append(
            ActionStep(
                f"Block storage bucket {bucket}",
                f"Block bucket {bucket} at the cloud proxy and ask the provider to preserve its "
                "access logs",
                ids,
            )
        )
    removed = [e for e in chain if e.event_name in {"file_delete", "service_delete"}]
    if removed:
        what = ", ".join(
            field_text(e, "service_name") or _basename(field_text(e, "file_path"))
            for e in removed
        )
        steps.append(
            ActionStep(
                "Preserve the evidence",
                "Preserve disk and memory images before any reimaging; the attacker already "
                f"removed {what}",
                [e.event_id for e in removed],
            )
        )
    services = [e for e in chain if e.event_name == "service_create"]
    if services:
        names = sorted({field_text(e, "service_name") for e in services})
        steps.append(
            ActionStep(
                "Look for the same attack elsewhere",
                f"Hunt across the estate for other {', '.join(names)} service creations and "
                "Office-spawned encoded PowerShell",
                [services[0].event_id],
            )
        )
    return steps


def _containment_answer(
    incident: Incident, role: UserRole, events: EventIndex
) -> tuple[str, list[Citation]]:
    steps = containment_steps(incident, events)
    lead = (
        "Priorities for the next 2 hours, in order, each tied to cited evidence:"
        if role == UserRole.SOC_ANALYST
        else "Containment for the next 2 hours, in priority order:"
    )
    numbered = [
        f"{idx}. {step.detail} ({', '.join(step.event_ids)})."
        for idx, step in enumerate(steps, start=1)
    ]
    used = [event_id for step in steps for event_id in step.event_ids]
    return "\n".join([lead, *numbered]), _cites_for(incident, used, limit=len(used))


def _initial_access_answer(
    incident: Incident, role: UserRole, events: EventIndex
) -> tuple[str, list[Citation]]:
    cites = _brief_citations(incident, "initial_access", "timeline")
    base = _initial_access_message(incident=incident, role=role, cite_text=_cite_text(cites))
    earliest = _mapped_phases(incident)[0] if _mapped_phases(incident) else None
    first = _entry_events(earliest, events)[:1]
    if not first or _phase_entry(incident, "initial_access") is not None:
        return base, cites
    event = first[0]
    parent = field_text(event, "parent_process")
    process = field_text(event, "process_name")
    if not parent or not process:
        return base, cites
    command = field_text(event, "command_line")
    command_bit = f" with `{_short_command(command)}`" if command else ""
    detail = (
        f" At {_clock(event.timestamp)} on {_host_of(event)}, {parent} spawned "
        f"{process}{command_bit} ({event.event_id}). That pattern is "
        "consistent with a malicious Office document and fits the suspected spear-phishing, "
        "but no email or mail-gateway log is in the pack to confirm delivery."
    )
    marker = " Open Attack Brief"
    head, sep, tail = base.partition(marker)
    return f"{head}{detail}{sep}{tail}", cites


def _evidence_answer(
    *,
    incident: Incident,
    role: UserRole,
    kind: str,
    events: EventIndex,
) -> tuple[str, list[Citation]] | None:
    if kind == "overview":
        return _timeline_walkthrough(incident, role, events)
    if kind == "techniques":
        return _techniques_answer(incident)
    if kind == "accounts":
        return _accounts_answer(incident, events)
    if kind == "lateral":
        return _lateral_answer(incident, events)
    if kind == "blast":
        return _blast_answer(incident, events)
    if kind == "gaps":
        return _gaps_answer(incident)
    if kind == "exfiltration":
        return _exfiltration_answer(incident, events)
    if kind == "containment":
        return _containment_answer(incident, role, events)
    if kind == "initial_access":
        return _initial_access_answer(incident, role, events)
    return None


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
    events: EventIndex | None = None,
) -> tuple[str, list[Citation]]:
    """Replace overview or stock-question dumps with a cited, evidence-built answer."""
    incident = next((item for item in state.incidents if item.incident_id == incident_id), None)
    if incident is None:
        return message, citations
    kind = classify_brief_kind(question)
    if kind is None:
        return message, citations
    if kind == "overview" and not (is_overview_question(question) or looks_like_dump(message)):
        return message, citations

    if events:
        built = _evidence_answer(incident=incident, role=role, kind=kind, events=events)
        if built is not None and built[1]:
            return built

    focus = infer_panel_focus(question) or "timeline"
    brief = _brief_message(
        incident=incident,
        role=role,
        focus=focus,
        kind=kind,
    )
    brief_citations = _brief_citations(incident, kind, focus) or citations
    return brief, brief_citations
