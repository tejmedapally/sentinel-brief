"""Evidence-based ATT&CK behavior rules. Catalogue supplies names and tactics."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import _BaseNetwork
from pathlib import PureWindowsPath

from sentinel_brief.attack.catalogue import AttackCatalogue, get_attack_catalogue
from sentinel_brief.attack.patterns import (
    PatternPack,
    event_capability,
    get_pattern_pack,
)
from sentinel_brief.correlate.entities import (
    field_text,
    field_value,
    ip_is_internal,
    parse_networks,
)
from sentinel_brief.models import EvidenceEvent, TechniqueEvidencing, TimelinePhase


@dataclass(frozen=True)
class BehaviorHit:
    rule_id: str
    technique_id: str
    evidencing: TechniqueEvidencing
    tactic: str | None = None
    seed: bool = False
    sources: tuple[str, ...] = ()


def _lower(value: str) -> str:
    return value.strip().lower()


def _basename(value: str) -> str:
    text = value.strip()
    if not text:
        return ""
    return PureWindowsPath(text.replace("/", "\\")).name.lower()


def _blob(event: EvidenceEvent) -> str:
    parts = [event.event_name]
    for source in (event.canonical, event.raw_fields):
        for val in (source or {}).values():
            if val is not None:
                parts.append(str(val))
    return " ".join(parts).lower()


def _port(event: EvidenceEvent) -> int | None:
    raw = field_value(event, "dst_port")
    try:
        return int(raw) if raw is not None and str(raw).strip() else None
    except (TypeError, ValueError):
        return None


def _hit(
    pack: PatternPack,
    rule_id: str,
    evidencing: TechniqueEvidencing,
    *,
    technique_id: str | None = None,
    tactic: str | None = None,
) -> BehaviorHit:
    rule = pack.rule(rule_id)
    return BehaviorHit(
        rule_id=rule.rule_id,
        technique_id=technique_id or rule.technique_id,
        evidencing=evidencing,
        tactic=tactic,
        seed=rule.seed,
        sources=rule.sources,
    )


def _has_any(text: str, tokens: tuple[str, ...]) -> bool:
    return any(token and token in text for token in tokens)


def _encoded_command(command: str, process: str, pack: PatternPack) -> bool:
    padded = f" {command} "
    if _has_any(command, pack.values("encoded_tokens")):
        return True
    if process in {"powershell.exe", "pwsh.exe"} or "powershell" in command:
        if _has_any(padded, pack.values("encoded_b64_markers")):
            return True
        # PowerShell accepts unambiguous prefixes of -EncodedCommand.
        for token in (" -e ", " -en ", " -enc", " /e ", " /en ", " /enc"):
            if token in padded:
                return True
    return False


def match_behaviors(
    event: EvidenceEvent,
    *,
    networks: list[_BaseNetwork] | None = None,
) -> list[BehaviorHit]:
    """Return ATT&CK behavior hits evidenced by one event. No pack IDs."""
    pack = get_pattern_pack()
    nets = networks if networks is not None else parse_networks(None)
    cap = event_capability(event, pack)
    blob = _blob(event)
    hits: list[BehaviorHit] = []

    parent = _basename(field_text(event, "parent_process"))
    process = _basename(field_text(event, "process_name") or field_text(event, "process_path"))
    command = field_text(event, "command_line").lower()
    target = _lower(field_text(event, "target_process"))
    service = _lower(field_text(event, "service_name") + " " + field_text(event, "service_path"))
    office_parents = set(pack.values("office_parents"))
    office_children = set(pack.values("office_suspicious_children"))
    lolbins = set(pack.values("lolbins"))
    archive_tools = set(pack.values("archive_tools"))
    integrity = _lower(field_text(event, "integrity_level"))

    # Must precede the generic shell hit: phase_for_event takes the first tactic.
    if (
        cap == "process_start"
        and parent in set(pack.values("service_shell_parents"))
        and integrity == "system"
    ):
        hits.append(
            _hit(
                pack,
                "service-system-shell",
                TechniqueEvidencing.DIRECT,
                tactic="privilege-escalation",
            )
        )

    if cap == "process_start" and parent in office_parents and process in office_children:
        hits.append(_hit(pack, "office-shell", TechniqueEvidencing.DIRECT))
        if process == "cmd.exe":
            hits.append(_hit(pack, "office-cmd", TechniqueEvidencing.DIRECT))
        if process in {"powershell.exe", "pwsh.exe"}:
            hits.append(_hit(pack, "office-powershell", TechniqueEvidencing.DIRECT))
        if process in lolbins:
            hits.append(_hit(pack, "office-lolbin", TechniqueEvidencing.DIRECT, tactic="stealth"))

    if cap == "process_start" and _encoded_command(command, process, pack):
        hits.append(_hit(pack, "encoded-command", TechniqueEvidencing.DIRECT, tactic="stealth"))
        hits.append(_hit(pack, "encoded-powershell", TechniqueEvidencing.DIRECT))
    elif cap == "process_start" and process in {"powershell.exe", "pwsh.exe"}:
        hits.append(_hit(pack, "powershell", TechniqueEvidencing.DIRECT))
    elif cap == "process_start" and process in {"cmd.exe", "wscript.exe", "cscript.exe"}:
        hits.append(_hit(pack, "windows-shell", TechniqueEvidencing.INFERRED))

    if cap == "process_start" and (
        process.replace(".exe", "") in pack.values("credential_tools")
        or _has_any(blob, pack.values("credential_tools"))
    ):
        hits.append(_hit(pack, "credential-tool", TechniqueEvidencing.DIRECT))

    lsass_dump = _has_any(blob, pack.values("lsass_dump_tokens")) and (
        "lsass" in blob or "comsvcs" in blob or "minidump" in blob
    )
    if cap == "process_start" and lsass_dump and (
        "procdump" in blob or "comsvcs" in blob or "minidump" in blob or process in lolbins
    ):
        hits.append(_hit(pack, "lsass-dump-command", TechniqueEvidencing.DIRECT))

    if cap == "process_access" and ("lsass" in target or "lsass" in blob):
        hits.append(_hit(pack, "lsass-access", TechniqueEvidencing.DIRECT))

    if cap == "process_start" and (
        process in archive_tools or any(tool in command for tool in archive_tools)
    ):
        hits.append(_hit(pack, "archive-utility", TechniqueEvidencing.DIRECT))

    if cap == "process_start" and "net " in f" {command} ":
        if "net user" in command and "/domain" in command:
            hits.append(_hit(pack, "domain-account-discovery", TechniqueEvidencing.DIRECT))
        elif "net user" in command:
            hits.append(_hit(pack, "account-discovery", TechniqueEvidencing.DIRECT))
        if "net group" in command or "net localgroup" in command:
            tid = "T1069.002" if "/domain" in command else "T1069.001"
            hits.append(
                _hit(pack, "group-discovery", TechniqueEvidencing.DIRECT, technique_id=tid)
            )
        if "net share" in command or "net view" in command:
            hits.append(_hit(pack, "share-discovery", TechniqueEvidencing.DIRECT))

    if cap == "process_start" and (
        command.startswith(("dir ", "ls ")) or " dir " in f" {command} "
    ):
        hits.append(_hit(pack, "file-discovery", TechniqueEvidencing.DIRECT))

    if cap == "process_start" and process in {"whoami.exe", "quser.exe", "qwinsta.exe"}:
        hits.append(_hit(pack, "owner-discovery", TechniqueEvidencing.DIRECT))
    if cap == "process_start" and process in {"systeminfo.exe", "nltest.exe"}:
        hits.append(_hit(pack, "system-discovery", TechniqueEvidencing.DIRECT))
    if cap == "process_start" and (
        process == "ipconfig.exe" or command.startswith("ipconfig")
    ):
        hits.append(_hit(pack, "network-discovery", TechniqueEvidencing.DIRECT))

    if cap == "process_start" and _has_any(command or blob, pack.values("download_cradles")):
        hits.append(_hit(pack, "download-cradle", TechniqueEvidencing.DIRECT))

    if cap == "process_start" and process in lolbins and parent not in office_parents:
        suspicious_lolbin = any(
            token in command for token in ("http://", "https://", "javascript:", "vbscript:", "scrobj")
        )
        if suspicious_lolbin:
            hits.append(_hit(pack, "lolbin-proxy", TechniqueEvidencing.DIRECT, tactic="stealth"))

    if cap == "process_start" and (
        process == "schtasks.exe" or "schtasks" in command
    ) and "/create" in command:
        hits.append(
            _hit(pack, "scheduled-task", TechniqueEvidencing.DIRECT, tactic="persistence")
        )

    if cap == "process_start" and (
        "vssadmin" in command and "delete" in command and "shadow" in command
    ):
        hits.append(_hit(pack, "inhibit-recovery", TechniqueEvidencing.DIRECT))

    if cap == "process_start" and (
        ("wevtutil" in command and " cl" in f" {command} ")
        or "clear-eventlog" in command
    ):
        hits.append(_hit(pack, "clear-logs", TechniqueEvidencing.DIRECT, tactic="stealth"))

    if cap == "file_create":
        path = field_text(event, "file_path").lower()
        suffix = _basename(path or field_text(event, "file_name"))
        size = field_value(event, "file_size_bytes")
        try:
            size_n = int(size) if size is not None else 0
        except (TypeError, ValueError):
            size_n = 0
        if suffix.endswith((".zip", ".7z", ".rar", ".cab")) or size_n >= pack.threshold(
            "staged_archive_bytes", 50_000_000
        ):
            hits.append(_hit(pack, "staged-archive", TechniqueEvidencing.DIRECT))
        elif any(token in suffix for token in ("lsass", "nanodump")) and suffix.endswith(
            (".dmp", ".zip", ".rar", ".tmp")
        ):
            hits.append(_hit(pack, "lsass-dump-file", TechniqueEvidencing.DIRECT))
        elif "\\temp\\" in path.replace("/", "\\") and suffix.endswith((".tmp", ".dmp")):
            hits.append(_hit(pack, "temp-dump-file", TechniqueEvidencing.INFERRED))

    if cap == "file_delete":
        hits.append(_hit(pack, "file-deletion", TechniqueEvidencing.DIRECT, tactic="stealth"))

    if cap == "service_create":
        if "psexesvc" in service or "psexec" in blob:
            hits.append(_hit(pack, "psexec-service", TechniqueEvidencing.DIRECT))
            hits.append(
                _hit(
                    pack,
                    "psexec-execution",
                    TechniqueEvidencing.DIRECT,
                    tactic="execution",
                )
            )
        else:
            hits.append(_hit(pack, "windows-service", TechniqueEvidencing.DIRECT))

    if cap == "service_delete":
        hits.append(_hit(pack, "service-delete", TechniqueEvidencing.INFERRED, tactic="stealth"))

    if cap == "process_start" and parent in {"psexesvc.exe", "psexec.exe"}:
        hits.append(_hit(pack, "psexec-shell", TechniqueEvidencing.DIRECT))

    if cap == "cloud_upload":
        owner = _lower(field_text(event, "bucket_owner"))
        if owner == "external":
            hits.append(_hit(pack, "external-cloud-upload", TechniqueEvidencing.DIRECT))

    if cap == "cloud_share":
        owner = _lower(field_text(event, "bucket_owner"))
        action = _lower(field_text(event, "action") + " " + field_text(event, "permission"))
        if owner == "external" or "public" in action or "anonymous" in action:
            hits.append(_hit(pack, "external-cloud-share", TechniqueEvidencing.DIRECT))

    if cap == "network_flow":
        dst_ip = field_text(event, "dst_ip")
        port = _port(event)
        external = bool(dst_ip) and not ip_is_internal(dst_ip, nets)
        port_map = pack.port_techniques()
        if external and port == 443:
            hits.append(_hit(pack, "external-web-c2", TechniqueEvidencing.INFERRED))
        elif external:
            hits.append(_hit(pack, "external-c2", TechniqueEvidencing.INFERRED))
        elif port in port_map:
            hits.append(_hit(pack, "lateral-remote-service", TechniqueEvidencing.DIRECT))
            mapped = port_map[port]
            if mapped == "T1021.002":
                hits.append(_hit(pack, "smb-admin-share", TechniqueEvidencing.DIRECT))
                hits.append(
                    _hit(
                        pack,
                        "lateral-tool-transfer",
                        TechniqueEvidencing.INFERRED,
                        tactic="lateral-movement",
                    )
                )
            elif mapped == "T1021.001":
                hits.append(_hit(pack, "rdp-remote-service", TechniqueEvidencing.DIRECT))
            elif mapped == "T1021.004":
                hits.append(_hit(pack, "ssh-remote-service", TechniqueEvidencing.DIRECT))
            elif mapped == "T1021.006":
                hits.append(_hit(pack, "winrm-remote-service", TechniqueEvidencing.DIRECT))

        bytes_sent = field_value(event, "bytes_sent")
        try:
            sent_n = int(bytes_sent) if bytes_sent is not None else 0
        except (TypeError, ValueError):
            sent_n = 0
        if external and sent_n >= pack.threshold("large_external_bytes_sent", 10_000_000):
            hits.append(
                _hit(
                    pack,
                    "large-external-transfer",
                    TechniqueEvidencing.DIRECT,
                    tactic="exfiltration",
                )
            )

    logon = _lower(field_text(event, "logon_type")).replace(" ", "")
    result = _lower(field_text(event, "result"))
    remote_logon = set(pack.values("remote_logon"))
    auth_failure = result == "failure" or (
        cap == "auth_failure" and result != "success"
    )
    if auth_failure:
        hits.append(_hit(pack, "failed-logon", TechniqueEvidencing.INFERRED))
    if cap == "auth_success" and result != "failure":
        if logon in remote_logon:
            hits.append(
                _hit(
                    pack,
                    "remote-valid-account",
                    TechniqueEvidencing.DIRECT,
                    tactic="lateral-movement",
                )
            )
            hits.append(_hit(pack, "remote-service-logon", TechniqueEvidencing.INFERRED))
        else:
            hits.append(
                _hit(
                    pack,
                    "interactive-valid-account",
                    TechniqueEvidencing.INFERRED,
                    tactic="initial-access",
                )
            )

    from sentinel_brief.attack.sigma_engine import match_sigma_rules

    hits.extend(match_sigma_rules(event))

    seen: set[str] = set()
    unique: list[BehaviorHit] = []
    for hit in hits:
        if hit.technique_id in seen:
            continue
        seen.add(hit.technique_id)
        unique.append(hit)
    return unique


_TACTIC_ALIASES = {
    "stealth": "defense_evasion",
    "defense_impairment": "defense_evasion",
}


def tactic_to_phase(tactic: str) -> TimelinePhase:
    token = tactic.strip().lower().replace("-", "_")
    token = _TACTIC_ALIASES.get(token, token)
    try:
        return TimelinePhase(token)
    except ValueError:
        return TimelinePhase.UNMAPPED


def primary_tactic(
    hit: BehaviorHit,
    catalogue: AttackCatalogue | None = None,
) -> str | None:
    if hit.tactic:
        return hit.tactic
    cat = catalogue or get_attack_catalogue()
    rec = cat.get(hit.technique_id)
    if rec is None or not rec.tactics:
        return None
    if len(rec.tactics) == 1:
        return rec.tactics[0]
    return None


def phase_for_event(
    event: EvidenceEvent,
    *,
    catalogue: AttackCatalogue | None = None,
    networks: list[_BaseNetwork] | None = None,
) -> TimelinePhase:
    cat = catalogue or get_attack_catalogue()
    hits = match_behaviors(event, networks=networks)
    ranked = [h for h in hits if h.evidencing == TechniqueEvidencing.DIRECT] + [
        h for h in hits if h.evidencing != TechniqueEvidencing.DIRECT
    ]
    for hit in ranked:
        tactic = primary_tactic(hit, cat)
        if tactic:
            phase = tactic_to_phase(tactic)
            if phase != TimelinePhase.UNMAPPED:
                return phase
    return TimelinePhase.UNMAPPED
