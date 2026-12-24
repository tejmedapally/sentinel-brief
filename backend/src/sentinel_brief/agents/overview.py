"""Facts for the Summary page: severity, counts, actions, decisions, open questions.

Code decides all of it from the incident's cited events. The LLM only rewrites
the paragraph from `plain_summary`.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from sentinel_brief.agents.brief_answer import (
    EventIndex,
    _accounts,
    _cited_events,
    _cites_for,
    _day,
    _external_destinations,
    _first_seen,
    _gap,
    _host_of,
    _hosts_in_evidence_order,
    _join_names,
    _size,
    containment_steps,
    reads_password_memory,
)
from sentinel_brief.correlate.entities import field_text
from sentinel_brief.correlate.exfiltration import is_external_upload
from sentinel_brief.models import (
    BlastKind,
    CoverageGap,
    Detection,
    EvidenceEvent,
    ExfiltrationStatus,
    Incident,
    IncidentOverview,
    OverviewPoint,
    Severity,
    SourceCount,
    SourceType,
)

_UNC_RE = re.compile(r"\\\\[\w.-]+(?:\\[^\s\\\"*]+)+")
_EVENT_ID_RE = re.compile(r"\bEVT-\d+\b")
_OFFICE_APPS = {
    "winword.exe": "a Microsoft Word document",
    "excel.exe": "a Microsoft Excel workbook",
    "powerpnt.exe": "a Microsoft PowerPoint file",
    "outlook.exe": "Microsoft Outlook",
}


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def _is_confirmed(incident: Incident) -> bool:
    return (
        incident.exfiltration is not None
        and incident.exfiltration.status == ExfiltrationStatus.CONFIRMED
    )


def _uploads(chain: Sequence[EvidenceEvent]) -> list[EvidenceEvent]:
    return [event for event in chain if is_external_upload(event)]


def _upload_size(uploads: Sequence[EvidenceEvent]) -> str:
    sizes = [field_text(event, "file_size_bytes") for event in uploads]
    return _size(str(sum(int(size) for size in sizes if size.isdigit()) or ""))


def _data_source(chain: Sequence[EvidenceEvent], uploads: Sequence[EvidenceEvent]) -> str:
    """Shared folder the uploaded archive was built from, when a command names both."""
    for upload in uploads:
        name = field_text(upload, "file_name").lower()
        for event in chain:
            command = field_text(event, "command_line")
            found = _UNC_RE.search(command)
            if name and name in command.lower() and found:
                return found.group(0)
    return ""


def _system_events(chain: Sequence[EvidenceEvent]) -> list[EvidenceEvent]:
    return [e for e in chain if field_text(e, "integrity_level").lower() == "system"]


def plain_summary(incident: Incident, events: EventIndex) -> str:
    """What happened, how far it went, what may be lost and what is unknown."""
    chain = _cited_events(incident, events)
    if not chain:
        return "No events in this investigation are linked to an attack."
    hosts = _hosts_in_evidence_order(incident)
    accounts = _join_names(_accounts(incident)) or "an unidentified account"
    first = chain[0]
    app = _OFFICE_APPS.get(field_text(first, "parent_process").lower())
    began = (
        f"a hidden command was launched from {app}"
        if app
        else "the first suspicious activity was logged"
    )
    where = f" on {_host_of(first)}" if _host_of(first) else ""
    parts = [f"On {_day(first.timestamp)}, {began}{where} under the account {accounts}."]

    reached: list[str] = []
    if len(hosts) > 1:
        reached.append(f"moved on to {_join_names(hosts[1:])}")
    if any(reads_password_memory(event) for event in chain):
        reached.append("read memory that holds passwords")
    system_hosts = list(dict.fromkeys(filter(None, map(_host_of, _system_events(chain)))))
    if system_hosts:
        reached.append(f"gained full control of {_join_names(system_hosts)}")
    if reached:
        parts.append(f"The attacker {_join_names(reached)}.")

    uploads = _uploads(chain)
    if uploads:
        size = _upload_size(uploads)
        source = _data_source(chain, uploads)
        parts.append(
            f"The cloud log then shows a {f'{size} ' if size else ''}file"
            f"{f' built from {source}' if source else ''} uploaded to storage outside the "
            "organisation. "
            + (
                "Network logs confirm the transfer."
                if _is_confirmed(incident)
                else "That transfer is not confirmed, because no network record matches it."
            )
        )
    if _gap(incident, "GAP-INITIAL-ACCESS") is not None:
        parts.append("The logs do not show how the attacker got in.")
    return " ".join(parts)


def _headline(incident: Incident, chain: Sequence[EvidenceEvent]) -> str:
    reached = f"Attacker reached {_count(len(_hosts_in_evidence_order(incident)), 'system')}"
    uploads = _uploads(chain)
    if not uploads:
        return reached
    size = _upload_size(uploads)
    what = f"{size} of data" if size else "data"
    if _is_confirmed(incident):
        return f"{reached} and sent {what} outside the organisation"
    return f"{reached} and may have taken {what}"


def _severity(incident: Incident, chain: list[EvidenceEvent]) -> tuple[Severity, list[OverviewPoint]]:
    """
    Critical: data logged leaving, plus stolen passwords, full control or spread.
    High: data logged leaving, or two of the others. Medium: one. Low: none.
    """

    def point(title: str, detail: str, event_ids: list[str]) -> OverviewPoint:
        return OverviewPoint(title=title, detail=detail, citations=_cites_for(incident, event_ids))

    reasons: list[OverviewPoint] = []
    uploads = _uploads(chain)
    data_left = bool(uploads) or (
        incident.exfiltration is not None
        and incident.exfiltration.status != ExfiltrationStatus.NOT_OBSERVED
    )
    if data_left and incident.exfiltration is not None:
        size = _upload_size(uploads)
        reasons.append(
            point(
                "Data left the organisation"
                if _is_confirmed(incident)
                else "Data may have left the organisation",
                f"{f'{size} logged as uploaded. ' if size else ''}{incident.exfiltration.reason}",
                [cite.ref_id for cite in incident.exfiltration.citations],
            )
        )

    system = _system_events(chain)
    if system:
        names = _join_names(list(dict.fromkeys(filter(None, map(_host_of, system)))))
        reasons.append(
            point(
                f"Full control of {names}" if names else "Full control of a system",
                "Commands ran as SYSTEM, the highest level of access on Windows.",
                [system[0].event_id],
            )
        )
    memory = [event for event in chain if reads_password_memory(event)]
    if memory:
        reasons.append(
            point(
                "Passwords may be exposed",
                f"Memory that holds logon credentials was read on {_host_of(memory[0])}.",
                [memory[0].event_id],
            )
        )
    hosts = _hosts_in_evidence_order(incident)
    if len(hosts) > 1:
        firsts = [
            _first_seen(item.citations)
            for item in incident.blast_radius
            if item.kind == BlastKind.HOST
        ]
        ordered = sorted(filter(None, firsts), key=lambda cite: cite.timestamp)
        reasons.append(
            point(
                "It spread past the first machine",
                f"Activity moved from {hosts[0]} to {_join_names(hosts[1:])}.",
                [cite.ref_id for cite in ordered],
            )
        )
    ips, _ = _external_destinations(chain)
    others = len(reasons) - int(data_left)
    for ip, ids in ips.items():
        reasons.append(
            point(
                "Contact with an outside server",
                f"{ip} was contacted {_count(len(ids), 'time')}.",
                ids,
            )
        )

    if data_left and others:
        level = Severity.CRITICAL
    elif data_left or others >= 2:
        level = Severity.HIGH
    elif others or ips:
        level = Severity.MEDIUM
    else:
        level = Severity.LOW
    return level, reasons


def _decisions(incident: Incident, chain: list[EvidenceEvent]) -> list[OverviewPoint]:
    out: list[OverviewPoint] = []
    hosts = _hosts_in_evidence_order(incident)
    if hosts:
        out.append(
            OverviewPoint(
                title=f"Approve taking {_count(len(hosts), 'system')} offline",
                detail=(
                    f"Isolating {_join_names(hosts)} stops further activity, but anyone who "
                    "relies on them loses access until they are cleared."
                ),
            )
        )
    uploads = _uploads(chain)
    if uploads:
        source = _data_source(chain, uploads)
        out.append(
            OverviewPoint(
                title="Bring in legal and privacy",
                detail=(
                    f"{f'The uploaded file was built from {source}. ' if source else ''}"
                    "The logs do not show whether it holds personal or health data, which "
                    "decides whether anyone must be notified."
                ),
                citations=_cites_for(incident, [event.event_id for event in uploads]),
            )
        )
    return out


def _question(incident: Incident, gap: CoverageGap, chain: list[EvidenceEvent]) -> OverviewPoint:
    """Turn a recorded gap into a question and the check that would answer it."""
    accounts = _join_names(_accounts(incident)) or "the affected account"
    host = _host_of(chain[0]) if chain else "the first system"
    uploads = _uploads(chain)
    upload_host = field_text(uploads[0], "source_host") if uploads else "the source system"
    email = f"Check email gateway and web proxy logs for {accounts} from before {host} was hit."
    command = f"Get the full command from the EDR console or PowerShell logs on {host}."
    logons = "Compare them with the domain controller's own logs; some entries contradict themselves."
    egress = (
        "Ask the storage provider for access logs, and check firewall and proxy records for "
        f"{upload_host} around the upload."
    )
    known = {
        "GAP-INITIAL-ACCESS": ("How did the attacker get in?", email),
        "GAP-TRUNCATED-COMMAND": ("What did the hidden command do?", command),
        "GAP-SCHEMA-LOGON": ("Can the logon records be trusted?", logons),
        "GAP-EXFIL-EGRESS": ("Did the data really leave?", egress),
    }
    title, detail = known.get(
        gap.gap_id, (gap.gap_id.removeprefix("GAP-").replace("-", " ").capitalize(), gap.description)
    )
    return OverviewPoint(
        title=title,
        detail=detail,
        citations=_cites_for(incident, _EVENT_ID_RE.findall(gap.description)),
    )


def build_overview(
    incident: Incident,
    events: Sequence[EvidenceEvent],
    detections: Sequence[Detection],
) -> IncidentOverview | None:
    index = {event.event_id: event for event in events}
    chain = _cited_events(incident, index)
    if not chain:
        return None
    linked = {event.event_id for event in chain}
    flagged = {row.event_id for row in detections}
    severity, reasons = _severity(incident, chain)
    uploads = _uploads(chain)
    present = [source for source in SourceType if any(e.source_type == source for e in events)]
    return IncidentOverview(
        severity=severity,
        severity_reasons=reasons,
        headline=_headline(incident, chain),
        events_total=len(events),
        events_linked=len(linked),
        events_flagged_unlinked=len(flagged - linked),
        sources=[
            SourceCount(
                source_type=source,
                total=sum(1 for e in events if e.source_type == source),
                linked=sum(1 for e in chain if e.source_type == source),
            )
            for source in present
        ],
        first_seen=chain[0].timestamp,
        last_seen=chain[-1].timestamp,
        data_uploaded=_upload_size(uploads) or None,
        actions=[
            OverviewPoint(
                title=step.title,
                detail=f"{step.detail}.",
                citations=_cites_for(incident, step.event_ids),
            )
            for step in containment_steps(incident, index)
        ],
        decisions=_decisions(incident, chain),
        open_questions=[_question(incident, gap, chain) for gap in incident.gaps],
    )
