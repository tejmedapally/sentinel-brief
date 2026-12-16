"""Deterministic ATT&CK mapping onto findings (T038). No LLM required."""

from __future__ import annotations

from collections.abc import Sequence

from sentinel_brief.attack.catalogue import AttackCatalogue, get_attack_catalogue
from sentinel_brief.models import (
    AttackTechniqueRef,
    CitationRefType,
    EvidenceEvent,
    Finding,
    TechniqueEvidencing,
)


def _event_blob(event: EvidenceEvent) -> str:
    parts = [event.event_name]
    for key in (
        "process_name",
        "command_line",
        "parent_process",
        "service_name",
        "service_path",
        "target_process",
        "file_name",
        "logon_type",
    ):
        val = event.raw_fields.get(key)
        if val is not None:
            parts.append(str(val))
    return " ".join(parts).lower()


def _techniques_for_event(
    event: EvidenceEvent,
    catalogue: AttackCatalogue,
) -> list[AttackTechniqueRef]:
    name = event.event_name.lower()
    blob = _event_blob(event)
    hits: list[tuple[str, TechniqueEvidencing]] = []

    if name == "process_access" and "lsass" in blob:
        hits.append(("T1003.001", TechniqueEvidencing.DIRECT))
    if name == "process_create":
        if any(tok in blob for tok in (" -enc", " -e ", "frombase64", "encodedcommand")):
            hits.append(("T1027", TechniqueEvidencing.DIRECT))
            hits.append(("T1059.001", TechniqueEvidencing.DIRECT))
        elif "powershell" in blob:
            hits.append(("T1059.001", TechniqueEvidencing.DIRECT))
        elif "cmd.exe" in blob or "wscript" in blob:
            hits.append(("T1059", TechniqueEvidencing.DIRECT))
        if "mimikatz" in blob or "procdump" in blob:
            hits.append(("T1003", TechniqueEvidencing.DIRECT))
    if name == "failed_logon":
        hits.append(("T1110", TechniqueEvidencing.DIRECT))
    if name == "user_logon":
        logon = str(event.raw_fields.get("logon_type") or "").lower()
        if logon in {"remote_interactive", "network", "remote"}:
            hits.append(("T1021", TechniqueEvidencing.DIRECT))
            hits.append(("T1078", TechniqueEvidencing.DIRECT))
        else:
            hits.append(("T1078", TechniqueEvidencing.INFERRED))
    if name == "service_create":
        if "psexesvc" in blob or "psexec" in blob:
            hits.append(("T1021.002", TechniqueEvidencing.DIRECT))
        hits.append(("T1543.003", TechniqueEvidencing.DIRECT))
    if name == "file_upload":
        hits.append(("T1567", TechniqueEvidencing.DIRECT))
    if name in {"file_download", "file_share"}:
        hits.append(("T1005", TechniqueEvidencing.DIRECT))
    if name == "file_view":
        hits.append(("T1083", TechniqueEvidencing.DIRECT))
    if name == "network_connection":
        dst_port = event.raw_fields.get("dst_port")
        try:
            port = int(dst_port) if dst_port is not None else None
        except (TypeError, ValueError):
            port = None
        if port in {22, 23, 3389, 445, 135, 139}:
            hits.append(("T1021", TechniqueEvidencing.DIRECT))
        else:
            hits.append(("T1071", TechniqueEvidencing.INFERRED))
    if name == "file_delete" or name == "service_delete":
        hits.append(("T1070", TechniqueEvidencing.INFERRED))

    # Deduplicate preserving first (stronger) hit.
    seen: set[str] = set()
    refs: list[AttackTechniqueRef] = []
    for tid, evidencing in hits:
        if tid in seen:
            continue
        seen.add(tid)
        refs.append(
            AttackTechniqueRef(
                technique_id=tid,
                name=catalogue.name_for(tid),
                evidencing=evidencing,
            )
        )
    return refs


def _phase_inferred(
    finding: Finding,
    catalogue: AttackCatalogue,
) -> list[AttackTechniqueRef]:
    """Weak phase→technique fallback when no event rules fired."""
    title = finding.title.lower()
    mapping = [
        ("credential access", "T1003", TechniqueEvidencing.INFERRED),
        ("lateral movement", "T1021", TechniqueEvidencing.INFERRED),
        ("defense evasion", "T1027", TechniqueEvidencing.INFERRED),
        ("execution", "T1059", TechniqueEvidencing.INFERRED),
        ("collection", "T1005", TechniqueEvidencing.INFERRED),
        ("exfiltration", "T1041", TechniqueEvidencing.INFERRED),
        ("command and control", "T1071", TechniqueEvidencing.INFERRED),
        ("persistence", "T1543.003", TechniqueEvidencing.INFERRED),
        ("initial access", "T1078", TechniqueEvidencing.INFERRED),
        ("discovery", "T1083", TechniqueEvidencing.INFERRED),
    ]
    for needle, tid, evidencing in mapping:
        if needle in title:
            return [
                AttackTechniqueRef(
                    technique_id=tid,
                    name=catalogue.name_for(tid),
                    evidencing=evidencing,
                )
            ]
    return []


def map_techniques_onto_findings(
    findings: Sequence[Finding],
    events: Sequence[EvidenceEvent],
    *,
    catalogue: AttackCatalogue | None = None,
) -> list[Finding]:
    """
    Attach attack_techniques to each finding from cited events (deterministic).
    Catalogue supplies display names; never invents technique IDs outside rules.
    """
    cat = catalogue or get_attack_catalogue()
    events_by_id = {e.event_id: e for e in events}
    updated: list[Finding] = []

    for finding in findings:
        event_ids = [
            c.ref_id for c in finding.citations if c.ref_type == CitationRefType.EVENT
        ]
        refs: list[AttackTechniqueRef] = []
        seen: set[str] = set()
        for eid in event_ids:
            ev = events_by_id.get(eid)
            if ev is None:
                continue
            for ref in _techniques_for_event(ev, cat):
                if ref.technique_id in seen:
                    continue
                seen.add(ref.technique_id)
                refs.append(ref)
        if not refs and finding.origin.value != "source_system":
            for ref in _phase_inferred(finding, cat):
                if ref.technique_id not in seen:
                    refs.append(ref)
        # Alert-only findings: brute-force style titles
        if not refs and "failed logon" in finding.title.lower():
            refs.append(
                AttackTechniqueRef(
                    technique_id="T1110",
                    name=cat.name_for("T1110"),
                    evidencing=TechniqueEvidencing.DIRECT,
                )
            )
        updated.append(finding.model_copy(update={"attack_techniques": refs}))
    return updated


def collect_incident_techniques(findings: Sequence[Finding]) -> list[AttackTechniqueRef]:
    """Deduplicated techniques across findings for panel display (direct preferred)."""
    best: dict[str, AttackTechniqueRef] = {}
    for finding in findings:
        for ref in finding.attack_techniques:
            prev = best.get(ref.technique_id)
            if prev is None or (
                prev.evidencing == TechniqueEvidencing.INFERRED
                and ref.evidencing == TechniqueEvidencing.DIRECT
            ):
                best[ref.technique_id] = ref
    return [best[k] for k in sorted(best)]
