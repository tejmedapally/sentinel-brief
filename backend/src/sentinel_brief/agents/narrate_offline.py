"""Deterministic offline narrator when Bedrock is unavailable (dev/demo)."""

from __future__ import annotations

import re
from typing import Any

from sentinel_brief.models import PanelFocus, UserRole

_TECHNIQUE_ID_RE = re.compile(r"\bt\d{4}(?:\.\d{3})?\b", re.IGNORECASE)

# Keep chat chips tight: cite what the answer claims, not a decorative timeline slice.
_CLAIM_CITE_LIMIT = 2
_ANCHOR_CITE_LIMIT = 1


def _dedupe(cites: list[dict[str, str]], *, limit: int) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for cite in cites:
        key = (cite.get("ref_type") or "", cite.get("ref_id") or "")
        if not key[0] or not key[1] or key in seen:
            continue
        seen.add(key)
        out.append({"ref_type": key[0], "ref_id": key[1]})
        if len(out) >= limit:
            break
    return out


def _first_cites(context: dict[str, Any], *, limit: int = _ANCHOR_CITE_LIMIT) -> list[dict[str, str]]:
    """Minimal grounding for the citation verifier (not a relevance ranking)."""
    allowed = context.get("allowed_citations") or []
    out: list[dict[str, str]] = []
    for item in allowed:
        if not isinstance(item, dict):
            continue
        rt = str(item.get("ref_type") or "")
        rid = str(item.get("ref_id") or "")
        if rt and rid:
            out.append({"ref_type": rt, "ref_id": rid})
        if len(out) >= limit:
            break
    return out


def _entry_cites(entry: dict[str, Any] | None, *, limit: int = _CLAIM_CITE_LIMIT) -> list[dict[str, str]]:
    if not entry:
        return []
    raw: list[dict[str, str]] = []
    for cite in entry.get("citations") or []:
        if not isinstance(cite, dict):
            continue
        raw.append(
            {
                "ref_type": str(cite.get("ref_type")),
                "ref_id": str(cite.get("ref_id")),
            }
        )
    return _dedupe(raw, limit=limit)


def _timeline_cites(
    context: dict[str, Any],
    *,
    limit: int = _CLAIM_CITE_LIMIT,
) -> list[dict[str, str]]:
    """First N chronology cites — only for timeline-scoped answers, not panel pointers."""
    incident = context.get("incident") or {}
    raw: list[dict[str, str]] = []
    for entry in incident.get("timeline") or []:
        raw.extend(_entry_cites(entry, limit=limit))
        if len(raw) >= limit:
            break
    return _dedupe(raw, limit=limit) or _first_cites(context, limit=limit)


def _phase_cites(
    timeline: list[Any],
    *,
    match,
    limit: int = _CLAIM_CITE_LIMIT,
) -> list[dict[str, str]]:
    raw: list[dict[str, str]] = []
    for entry in timeline:
        if not match(entry):
            continue
        raw.extend(_entry_cites(entry, limit=limit))
        if len(raw) >= limit:
            break
    return _dedupe(raw, limit=limit)


def _blast_cites(context: dict[str, Any], *, limit: int = _CLAIM_CITE_LIMIT) -> list[dict[str, str]]:
    incident = context.get("incident") or {}
    raw: list[dict[str, str]] = []
    for item in incident.get("blast_radius") or []:
        for c in item.get("citations") or []:
            raw.append({"ref_type": str(c["ref_type"]), "ref_id": str(c["ref_id"])})
            if len(raw) >= limit:
                break
        if len(raw) >= limit:
            break
    return _dedupe(raw, limit=limit) or _first_cites(context, limit=limit)


def _attack_cites(context: dict[str, Any], *, limit: int = _CLAIM_CITE_LIMIT) -> list[dict[str, str]]:
    """Citations from findings that actually carry ATT&CK technique mappings."""
    incident = context.get("incident") or {}
    raw: list[dict[str, str]] = []
    for finding in incident.get("findings") or []:
        techs = finding.get("attack_techniques") or []
        if not techs:
            continue
        for c in finding.get("citations") or []:
            raw.append({"ref_type": str(c["ref_type"]), "ref_id": str(c["ref_id"])})
            if len(raw) >= limit:
                break
        if len(raw) >= limit:
            break
    return _dedupe(raw, limit=limit) or _first_cites(context, limit=limit)


def _phase_label(phase: object) -> str:
    return str(phase or "").replace("_", " ")


def _entry_start(entry: dict[str, Any]) -> tuple[str, int]:
    """Sort key: earliest citation timestamp, then chronology order."""
    times = [
        str(c.get("timestamp") or "")
        for c in (entry.get("citations") or [])
        if isinstance(c, dict)
    ]
    times = [t for t in times if t]
    earliest = min(times) if times else ""
    return (earliest, int(entry.get("order") or 0))


def _earliest_phase(timeline: list[Any]) -> dict[str, Any] | None:
    if not timeline:
        return None
    return min(timeline, key=_entry_start)


def _earliest_cite(entry: dict[str, Any]) -> dict[str, str] | None:
    cites = [
        c
        for c in (entry.get("citations") or [])
        if isinstance(c, dict) and c.get("ref_type") and c.get("ref_id")
    ]
    if not cites:
        return None
    cites.sort(key=lambda c: str(c.get("timestamp") or ""))
    lead = cites[0]
    return {
        "ref_type": str(lead.get("ref_type")),
        "ref_id": str(lead.get("ref_id")),
        "timestamp": str(lead.get("timestamp") or ""),
    }


def _phase_arc(timeline: list[Any], *, limit: int = 6) -> str:
    labels = [_phase_label(e.get("phase")) for e in timeline if e.get("phase")]
    if not labels:
        return ""
    shown = labels[:limit]
    arc = " → ".join(shown)
    extra = len(labels) - len(shown)
    if extra > 0:
        arc += f" (+{extra} more)"
    return arc


def _timeline_pointer(
    *,
    title: str,
    timeline: list[Any],
    role: UserRole,
) -> str:
    """Short answer; full walkthrough lives in Attack Brief chronology."""
    count = len(timeline)
    arc = _phase_arc(timeline)
    if count == 0:
        return (
            f"No reconstructed phases yet for **{title}**. "
            "Refresh the investigation, then use **Attack Brief → Chronology**."
        )
    if role == UserRole.CISO:
        return (
            f"**{title}** has {count} reconstructed phase(s)"
            + (f": {arc}." if arc else ".")
            + " Open **Attack Brief → Chronology** for the full walkthrough; "
            "this chat stays short."
        )
    return (
        f"**{title}** spans {count} phase(s)"
        + (f" ({arc})" if arc else "")
        + ". Step through **Attack Brief → Chronology** for summaries, "
        "ATT&CK, and citations; use chat for targeted follow-ups."
    )


def _wants_attack(q: str) -> bool:
    if any(
        k in q
        for k in (
            "att&ck",
            "mitre",
            "technique id",
            "techniques",
            "technique",  # singular — "most dangerous technique"
            "attack technique",
            "attach technique",  # common typo for "attack"
        )
    ):
        return True
    return bool(_TECHNIQUE_ID_RE.search(q))


def _wants_priority_technique(q: str) -> bool:
    """Ask for the most dangerous / critical / severe technique (not the full list)."""
    if "technique" not in q and not _TECHNIQUE_ID_RE.search(q):
        return False
    return any(
        k in q
        for k in (
            "most dangerous",
            "most critical",
            "most severe",
            "most impactful",
            "highest risk",
            "worst technique",
            "dangerous technique",
            "critical technique",
        )
    )


def _technique_danger_score(tech: dict[str, Any]) -> int:
    """
    Deterministic severity heuristic for offline ranking.
    Prefers impact / exfil / credential theft over pure defense-evasion noise.
    """
    tid = str(tech.get("technique_id") or "").lower()
    name = str(tech.get("name") or "").lower()
    score = 10
    id_weights: list[tuple[str, int]] = [
        ("t1485", 100),
        ("t1486", 100),
        ("t1490", 95),
        ("t1567", 92),
        ("t1048", 90),
        ("t1041", 88),
        ("t1003", 86),
        ("t1558", 84),
        ("t1552", 82),
        ("t1078", 80),
        ("t1021", 78),
        ("t1570", 76),
        ("t1059", 74),
        ("t1204", 72),
        ("t1055", 70),
        ("t1547", 60),
        ("t1053", 58),
        ("t1027", 35),
        ("t1036", 35),
        ("t1070", 35),
    ]
    for prefix, weight in id_weights:
        if tid.startswith(prefix):
            score = max(score, weight)
            break
    for kw, weight in (
        ("ransomware", 100),
        ("inhibit system recovery", 95),
        ("exfiltration", 92),
        ("lsass", 86),
        ("credential", 84),
        ("pass the hash", 84),
        ("remote services", 78),
        ("powershell", 74),
        ("obfuscated", 35),
        ("masquerading", 35),
        ("indicator removal", 35),
    ):
        if kw in name:
            score = max(score, weight)
    return score


def _pick_priority_technique(
    techs: list[Any],
    context: dict[str, Any],
) -> dict[str, Any] | None:
    if not techs:
        return None
    # Prefer techniques that also appear as direct evidence on findings.
    direct: set[str] = set()
    for finding in (context.get("incident") or {}).get("findings") or []:
        for t in finding.get("attack_techniques") or []:
            if str(t.get("evidencing") or "").lower() == "direct":
                tid = str(t.get("technique_id") or "")
                if tid:
                    direct.add(tid.lower())

    def sort_key(tech: dict[str, Any]) -> tuple[int, int, str]:
        tid = str(tech.get("technique_id") or "").lower()
        return (
            _technique_danger_score(tech),
            1 if tid in direct else 0,
            tid,
        )

    return max(techs, key=sort_key)


def _wants_first_detection(q: str) -> bool:
    if any(
        k in q
        for k in (
            "first event",
            "first detected",
            "earliest event",
            "earliest detection",
            "when was the attack first",
            "first observation",
            "identified as the first",
            "why is it identified as the first",
            "why is it the first",
        )
    ):
        return True
    return "first" in q and any(
        k in q for k in ("detect", "detection", "event", "seen", "observ", "spotted")
    )


def _wants_lateral(q: str) -> bool:
    """Host movement / pivot — not the full blast inventory."""
    return any(
        k in q
        for k in (
            "lateral",
            "move to",
            "moved to",
            "after the initial foothold",
            "after foothold",
            "after the foothold",
            "pivot",
            "which internal hosts",
            "hosts did the attacker",
        )
    )


def _wants_blast(q: str) -> bool:
    # Keep this tight so lateral/foothold questions do not collapse into blast dump.
    if _wants_lateral(q):
        return False
    return any(
        k in q
        for k in (
            "blast radius",
            "affected host",
            "affected hosts",
            "user accounts",
            "every affected",
            "compromised host",
            "compromised account",
            "compromised hosts",
            "compromised accounts",
        )
    )


def _wants_gaps(q: str) -> bool:
    return any(k in q for k in ("gap", "coverage", "missing log", "log coverage"))


def _wants_provenance(q: str) -> bool:
    return any(k in q for k in ("alert", "provenance", "origin", "source system"))


def _match_technique(q: str, techs: list[Any]) -> dict[str, Any] | None:
    """If the question names a mapped technique id, return that technique."""
    ranked = sorted(
        (t for t in techs if t.get("technique_id")),
        key=lambda t: len(str(t.get("technique_id"))),
        reverse=True,
    )
    for tech in ranked:
        tid = str(tech.get("technique_id") or "").lower()
        if tid and tid in q:
            return tech
    return None


def _match_blast_entity(q: str, blast: list[Any]) -> dict[str, Any] | None:
    """If the question names a blast host/account, return that entity."""
    ranked = sorted(
        (i for i in blast if i.get("value")),
        key=lambda i: len(str(i.get("value"))),
        reverse=True,
    )
    for item in ranked:
        val = str(item.get("value") or "").lower()
        if val and val in q:
            return item
    return None


def _technique_cites(
    context: dict[str, Any],
    technique_id: str,
    *,
    limit: int = _CLAIM_CITE_LIMIT,
) -> list[dict[str, str]]:
    incident = context.get("incident") or {}
    raw: list[dict[str, str]] = []
    tid = technique_id.lower()
    for finding in incident.get("findings") or []:
        techs = finding.get("attack_techniques") or []
        if not any(str(t.get("technique_id") or "").lower() == tid for t in techs):
            continue
        for c in finding.get("citations") or []:
            raw.append({"ref_type": str(c["ref_type"]), "ref_id": str(c["ref_id"])})
            if len(raw) >= limit:
                break
        if len(raw) >= limit:
            break
    return _dedupe(raw, limit=limit) or _attack_cites(context, limit=limit)


def _entity_cites(item: dict[str, Any], *, limit: int = _CLAIM_CITE_LIMIT) -> list[dict[str, str]]:
    raw: list[dict[str, str]] = []
    for c in item.get("citations") or []:
        raw.append({"ref_type": str(c["ref_type"]), "ref_id": str(c["ref_id"])})
        if len(raw) >= limit:
            break
    return _dedupe(raw, limit=limit)


def _attack_answer(
    *,
    techs: list[Any],
    context: dict[str, Any],
    role: UserRole,
    question: str = "",
) -> dict[str, Any]:
    q = question.lower()
    specific = _match_technique(q, techs) if q else None
    if not specific and q and _wants_priority_technique(q):
        specific = _pick_priority_technique(techs, context)
        if specific:
            tid = str(specific.get("technique_id"))
            name = str(specific.get("name") or tid)
            cites = _technique_cites(context, tid, limit=_CLAIM_CITE_LIMIT)
            reason = (
                "Ranked highest among mapped techniques for business impact "
                "(credential theft, lateral movement, exfil, or destructive actions "
                "outrank pure defense-evasion noise)."
            )
            message = (
                f"Most concerning mapped technique: **{tid}** ({name}). {reason} "
                "Open the **ATT&CK** panel — the UI selects this technique."
            )
            return {
                "message": message,
                "citations": cites or _first_cites(context),
                "panel_focus": PanelFocus.ATTACK.value,
                "focus_target": {"kind": "technique", "id": tid},
            }

    if specific:
        tid = str(specific.get("technique_id"))
        name = str(specific.get("name") or tid)
        cites = _technique_cites(context, tid, limit=_CLAIM_CITE_LIMIT)
        message = (
            f"**{tid}** ({name}) is mapped on this incident. "
            "Open the **ATT&CK** panel — the UI selects this technique for evidencing events."
        )
        return {
            "message": message,
            "citations": cites or _first_cites(context),
            "panel_focus": PanelFocus.ATTACK.value,
            "focus_target": {"kind": "technique", "id": tid},
        }

    cites = _attack_cites(context, limit=_ANCHOR_CITE_LIMIT)
    if not techs:
        message = (
            "No ATT&CK techniques mapped yet for this incident. "
            "Open the **ATT&CK** panel after Refresh."
        )
    else:
        sample = ", ".join(
            f"{t.get('technique_id')} ({t.get('name')})" for t in techs[:3]
        )
        extra = len(techs) - min(len(techs), 3)
        more = f" (+{extra} more)" if extra > 0 else ""
        if role == UserRole.CISO:
            message = (
                f"{len(techs)} mapped ATT&CK technique(s), including {sample}{more}. "
                "Open the **ATT&CK** panel for the full list and evidencing events."
            )
        else:
            message = (
                f"{len(techs)} mapped ATT&CK technique(s) for containment planning, "
                f"including {sample}{more}. "
                "Open the **ATT&CK** panel for per-technique SIEM evidence."
            )
    return {
        "message": message,
        "citations": cites,
        "panel_focus": PanelFocus.ATTACK.value,
    }


def _blast_answer(
    *,
    title: str,
    blast: list[Any],
    context: dict[str, Any],
    role: UserRole,
    question: str = "",
) -> dict[str, Any]:
    q = question.lower()
    specific = _match_blast_entity(q, blast) if q else None
    if specific:
        kind = str(specific.get("kind") or "host")
        value = str(specific.get("value"))
        cites = _entity_cites(specific) or _blast_cites(
            context, limit=_ANCHOR_CITE_LIMIT
        )
        label = "host" if kind == "host" else "account"
        message = (
            f"Blast evidence for {label} **{value}** is on the active incident. "
            f"Open the **Blast** panel — the UI selects this {label}."
        )
        return {
            "message": message,
            "citations": cites or _first_cites(context),
            "panel_focus": PanelFocus.BLAST_RADIUS.value,
            "focus_target": {"kind": kind if kind in ("host", "account") else "host", "id": value},
        }

    hosts = [i["value"] for i in blast if i.get("kind") == "host"]
    accounts = [i["value"] for i in blast if i.get("kind") == "account"]
    host_sample = hosts[:8]
    account_sample = accounts[:8]
    cites = _blast_cites(context, limit=_ANCHOR_CITE_LIMIT)
    host_more = len(hosts) - len(host_sample)
    acct_more = len(accounts) - len(account_sample)
    host_tail = f" (+{host_more} more)" if host_more > 0 else ""
    acct_tail = f" (+{acct_more} more)" if acct_more > 0 else ""
    if role == UserRole.CISO:
        message = (
            f"For **{title}**, blast radius currently includes "
            f"{len(hosts)} host(s) and {len(accounts)} account(s). "
            f"Hosts: {', '.join(host_sample) or 'none listed'}{host_tail}. "
            f"Accounts: {', '.join(account_sample) or 'none listed'}{acct_tail}. "
            "Open the **Blast** panel for the full evidenced scope."
        )
    else:
        message = (
            f"Blast radius for **{title}**: {len(hosts)} host(s), "
            f"{len(accounts)} account(s). "
            f"Hosts include {', '.join(host_sample) or '(none)'}{host_tail}; "
            f"accounts include {', '.join(account_sample) or '(none)'}{acct_tail}. "
            "Open the **Blast** panel for the complete inventory."
        )
    return {
        "message": message,
        "citations": cites,
        "panel_focus": PanelFocus.BLAST_RADIUS.value,
    }


def _lateral_answer(
    *,
    title: str,
    timeline: list[Any],
    context: dict[str, Any],
    role: UserRole,
) -> dict[str, Any]:
    def _is_lateral(entry: dict[str, Any]) -> bool:
        phase = str(entry.get("phase") or "").lower()
        summary = str(entry.get("summary") or "").lower()
        return "lateral" in phase or "lateral" in summary or "remote service" in summary

    phases = [e for e in timeline if _is_lateral(e)]
    if not phases:
        return {
            "message": (
                f"No lateral-movement phase is reconstructed yet for **{title}**. "
                "Open **Attack Brief → Chronology** and the **Blast** panel after Refresh."
            ),
            "citations": _first_cites(context),
            "panel_focus": PanelFocus.TIMELINE.value,
        }
    lead = min(phases, key=_entry_start)
    cites = _entry_cites(lead) or _phase_cites(
        timeline, match=_is_lateral
    ) or _first_cites(context)
    phase = _phase_label(lead.get("phase")) or "lateral movement"
    summary = str(
        lead.get("summary") if role != UserRole.CISO else lead.get("executive_summary")
        or lead.get("summary")
        or ""
    ).strip()
    if role != UserRole.CISO and lead.get("summary"):
        summary = str(lead.get("summary") or summary).strip()
    if len(summary) > 240:
        summary = summary[:237].rstrip() + "…"
    detail = f" {summary}." if summary else ""
    message = (
        f"After the initial foothold on **{title}**, evidenced internal movement is "
        f"in **{phase}** ({len(phases)} related phase bucket(s)).{detail} "
        "That is the movement path — not the full blast inventory. "
        "Open **Attack Brief → Chronology** — the UI selects that phase — then "
        "**Blast** for every host/account in scope."
    )
    return {
        "message": message,
        "citations": cites,
        "panel_focus": PanelFocus.TIMELINE.value,
    }


def _intent_order(q: str) -> list[str]:
    """Topic keys in the order the user asked about them."""
    needles: list[tuple[str, tuple[str, ...]]] = [
        (
            "attack",
            (
                "att&ck",
                "mitre",
                "technique id",
                "techniques",
                "technique",
                "attack technique",
                "attach technique",
            ),
        ),
        (
            "lateral",
            (
                "lateral",
                "move to",
                "moved to",
                "after the initial foothold",
                "after foothold",
                "after the foothold",
                "pivot",
                "which internal hosts",
                "hosts did the attacker",
            ),
        ),
        (
            "blast",
            (
                "blast radius",
                "affected host",
                "affected hosts",
                "user accounts",
                "every affected",
                "compromised host",
                "compromised account",
                "compromised hosts",
                "compromised accounts",
            ),
        ),
        ("gaps", ("gap", "coverage", "missing log", "log coverage")),
        ("provenance", ("alert", "provenance", "origin", "source system")),
    ]
    hits: list[tuple[int, str]] = []
    for key, words in needles:
        idxs = [q.find(w) for w in words if w in q]
        if idxs:
            hits.append((min(idxs), key))
    hits.sort(key=lambda item: item[0])
    return [key for _, key in hits]


def narrate_offline(
    *,
    question: str,
    context: dict[str, Any],
    role: UserRole,
) -> dict[str, Any]:
    """
    Rule-based answer from packed context. Always cites real allowed refs.
    Tone differs by role; facts stay the same.

    Citation policy: attach only evidence that supports the claim (or a single
    verifier anchor for panel pointers). Never dump the first N timeline events.
    Compound questions (e.g. ATT&CK + blast) get a short answer for each topic.
    """
    q = question.lower()
    incident = context.get("incident") or {}
    title = incident.get("title") or incident.get("incident_id") or "active incident"
    timeline = incident.get("timeline") or []
    blast = incident.get("blast_radius") or []
    gaps = incident.get("gaps") or []
    techs = incident.get("techniques") or []

    # Compound / single panel questions (do not early-return only on ATT&CK).
    ordered = _intent_order(q)
    panel_parts: list[dict[str, Any]] = []
    if "attack" in ordered and _wants_attack(q):
        panel_parts.append(
            _attack_answer(
                techs=techs, context=context, role=role, question=q
            )
        )
    if "lateral" in ordered and _wants_lateral(q):
        panel_parts.append(
            _lateral_answer(
                title=title, timeline=timeline, context=context, role=role
            )
        )
    if "blast" in ordered and _wants_blast(q):
        panel_parts.append(
            _blast_answer(
                title=title,
                blast=blast,
                context=context,
                role=role,
                question=q,
            )
        )
    if len(panel_parts) >= 2:
        messages = [str(p["message"]) for p in panel_parts]
        cites = _dedupe(
            [c for p in panel_parts for c in (p.get("citations") or [])],
            limit=_CLAIM_CITE_LIMIT,
        ) or _first_cites(context)
        # Prefer the first part that names a concrete row to deep-link.
        focus_target = next(
            (p.get("focus_target") for p in panel_parts if p.get("focus_target")),
            None,
        )
        out: dict[str, Any] = {
            "message": " ".join(messages),
            "citations": cites,
            "panel_focus": panel_parts[0]["panel_focus"],
        }
        if focus_target:
            out["focus_target"] = focus_target
        return out
    if len(panel_parts) == 1:
        return panel_parts[0]

    # Named host/account or technique without generic panel phrasing
    if _match_blast_entity(q, blast):
        return _blast_answer(
            title=title, blast=blast, context=context, role=role, question=q
        )
    if _match_technique(q, techs):
        return _attack_answer(
            techs=techs, context=context, role=role, question=q
        )

    # Gaps / coverage
    if _wants_gaps(q):
        cites = _first_cites(context, limit=_ANCHOR_CITE_LIMIT)
        if gaps:
            lead = gaps[0]
            lead_txt = f"{lead.get('gap_id')}: {lead.get('description')}"
            if role == UserRole.CISO:
                message = (
                    f"Confidence is limited by {len(gaps)} coverage gap(s). "
                    f"Example — {lead_txt}. "
                    "Open the **Gaps** panel for the full list."
                )
            else:
                message = (
                    f"{len(gaps)} coverage limit(s) affect confidence. "
                    f"Example — {lead_txt}. "
                    "Open the **Gaps** panel for details."
                )
        else:
            message = "No coverage gaps recorded for this incident."
        return {
            "message": message,
            "citations": cites,
            "panel_focus": PanelFocus.GAPS.value,
        }

    # Provenance / alerts / origins
    if _wants_provenance(q):
        alerts = incident.get("alerts") or []
        findings = incident.get("findings") or []
        origins = sorted({f.get("origin") for f in findings if f.get("origin")})
        cites = _dedupe(
            [{"ref_type": "alert", "ref_id": a["alert_id"]} for a in alerts[:_CLAIM_CITE_LIMIT]],
            limit=_CLAIM_CITE_LIMIT,
        )
        if not cites:
            cites = _first_cites(context)
        if role == UserRole.CISO:
            message = (
                f"**{title}** preserves {len(alerts)} source alert(s). "
                f"Finding origins present: {', '.join(origins) or 'n/a'}."
            )
        else:
            names = [a.get("name") for a in alerts[:3]]
            message = (
                f"Source alerts ({len(alerts)}): {names or ['none on this incident']}. "
                f"Finding origins: {', '.join(origins) or 'n/a'}."
            )
        return {
            "message": message,
            "citations": cites,
            "panel_focus": PanelFocus.PROVENANCE.value,
        }

    # First detected / earliest evidenced event (before generic timeline pointer)
    if _wants_first_detection(q):
        earliest = _earliest_phase(timeline)
        if not earliest:
            return {
                "message": (
                    f"No chronology events are available yet for **{title}**. "
                    "Refresh the investigation, then open **Attack Brief → Chronology**."
                ),
                "citations": _first_cites(context),
                "panel_focus": PanelFocus.TIMELINE.value,
            }
        phase = _phase_label(earliest.get("phase"))
        lead_cite = _earliest_cite(earliest)
        when = (lead_cite or {}).get("timestamp") or "the earliest cited time"
        # Prefer a short clock-friendly fragment if ISO-like.
        if "T" in when:
            when = when.replace("T", " ").replace("Z", " UTC")
        summary = str(
            earliest.get("summary")
            or earliest.get("executive_summary")
            or ""
        ).strip()
        if len(summary) > 220:
            summary = summary[:217].rstrip() + "…"
        cites = (
            [{"ref_type": lead_cite["ref_type"], "ref_id": lead_cite["ref_id"]}]
            if lead_cite
            else _entry_cites(earliest, limit=_ANCHOR_CITE_LIMIT)
        ) or _first_cites(context)
        why = (
            "It is first because Attack Brief chronology orders phases by the "
            "earliest SIEM citation timestamp in each bucket — not by ATT&CK "
            "tactic name. The earliest evidenced activity may be labeled "
            f"**{phase}** even when a classic initial-access event is missing."
        )
        detail = f" {summary}." if summary else ""
        if role == UserRole.CISO:
            message = (
                f"Earliest evidenced activity for **{title}** is in **{phase}** "
                f"({when}). {why} Open **Attack Brief → Chronology** on that step."
            )
        elif lead_cite:
            message = (
                f"The first evidenced detection for **{title}** is "
                f"{lead_cite['ref_type']}:{lead_cite['ref_id']} "
                f"at {when} in **{phase}**.{detail} {why} "
                "Open **Attack Brief → Chronology** on that step for full fields."
            )
        else:
            message = (
                f"The first evidenced phase for **{title}** is **{phase}** "
                f"at {when}.{detail} {why} "
                "Open **Attack Brief → Chronology** on that step for full fields."
            )
        return {
            "message": message,
            "citations": cites,
            "panel_focus": PanelFocus.TIMELINE.value,
        }

    # Exfiltration
    if any(k in q for k in ("exfil", "data movement", "data transfer")):
        def _is_exfil(entry: dict[str, Any]) -> bool:
            phase = str(entry.get("phase") or "").lower()
            summary = str(entry.get("summary") or "").lower()
            return "exfil" in phase or "exfil" in summary or "upload" in summary

        exfil_phases = [e for e in timeline if _is_exfil(e)]
        if exfil_phases:
            lead = min(exfil_phases, key=_entry_start)
            phase = _phase_label(lead.get("phase")) or "exfiltration"
            cites = _entry_cites(lead) or _phase_cites(
                timeline, match=_is_exfil
            ) or _first_cites(context)
            lead_cite = _earliest_cite(lead)
            when = (lead_cite or {}).get("timestamp") or ""
            if "T" in when:
                when = when.replace("T", " ").replace("Z", " UTC")
            summary = str(
                lead.get("summary")
                if role != UserRole.CISO
                else (lead.get("executive_summary") or lead.get("summary"))
                or ""
            ).strip()
            if role != UserRole.CISO and lead.get("summary"):
                summary = str(lead.get("summary") or summary).strip()
            if len(summary) > 240:
                summary = summary[:237].rstrip() + "…"
            when_bit = f" around {when}" if when else ""
            detail = f" {summary}." if summary else ""
            message = (
                f"Exfiltration evidence for **{title}** appears in **{phase}**"
                f"{when_bit}.{detail} "
                "Treat only cited cloud/transfer events as confirmed. "
                "Open **Attack Brief → Chronology** — the UI selects that phase."
            )
        else:
            cites = _first_cites(context)
            message = (
                f"No confirmed data-exfiltration phase is recorded for **{title}**. "
                "State non-confirmation unless enrichment fills the gap."
            )
        return {
            "message": message,
            "citations": cites,
            "panel_focus": PanelFocus.TIMELINE.value,
        }

    # Full timeline walkthrough (before "initial access" substring matches)
    if any(
        k in q
        for k in (
            "walk me through",
            "full attack timeline",
            "attack timeline",
            "last observed",
        )
    ):
        # Pointer answer: one anchor cite for the verifier; Brief holds the rest.
        cites = _timeline_cites(context, limit=_ANCHOR_CITE_LIMIT)
        message = _timeline_pointer(title=title, timeline=timeline, role=role)
        if role != UserRole.CISO and timeline:
            message += (
                " For containment, validate cited hosts/accounts after reviewing the Brief."
            )
        return {
            "message": message,
            "citations": cites,
            "panel_focus": PanelFocus.TIMELINE.value,
        }

    # Initial access vector
    if "access vector" in q or q.strip().startswith("what was the initial access"):
        # Prefer an explicit initial_access phase; else earliest by citation time.
        labeled = [
            e
            for e in timeline
            if "initial" in str(e.get("phase") or "").lower()
        ]

        if labeled:
            foothold = min(labeled, key=_entry_start)
        elif timeline:
            foothold = _earliest_phase(timeline)
        else:
            foothold = None

        if foothold:
            phase = _phase_label(foothold.get("phase"))
            summary = str(
                foothold.get("executive_summary")
                or foothold.get("summary")
                or ""
            ).strip()
            if role != UserRole.CISO and foothold.get("summary"):
                # Analyst gets the denser technical line when available.
                summary = str(foothold.get("summary") or summary).strip()
            if len(summary) > 280:
                summary = summary[:277].rstrip() + "…"

            email_gap = next(
                (
                    g
                    for g in gaps
                    if str(g.get("gap_id") or "") == "GAP-NO-EMAIL"
                    or "phish" in str(g.get("description") or "").lower()
                    or "email channel" in str(g.get("description") or "").lower()
                ),
                None,
            )
            cites = _entry_cites(foothold) or _first_cites(context)

            if "initial" in phase.lower():
                lead = (
                    f"Initial access for **{title}** is evidenced in **{phase}**:"
                )
            else:
                lead = (
                    f"Earliest foothold evidence for **{title}** is categorized as "
                    f"**{phase}** (not a confirmed mail/phish event):"
                )
            parts = [f"{lead} {summary}"]
            if email_gap:
                parts.append(
                    "Spear-phishing/mail as the delivery vector cannot be confirmed "
                    "or ruled out — no email channel in the evidence pack."
                )
            parts.append(
                "Open **Attack Brief → Chronology** on that step for full SIEM fields "
                "and citations."
            )
            message = " ".join(parts)
        else:
            cites = _first_cites(context)
            message = f"No foothold timeline phase is available for **{title}**."
        return {
            "message": message,
            "citations": cites,
            "panel_focus": PanelFocus.TIMELINE.value,
        }

    # Executive summary
    if any(k in q for k in ("executive summary", "board", "3-sentence", "three sentence")):
        cites = _timeline_cites(context, limit=_CLAIM_CITE_LIMIT)
        phase_count = len(timeline)
        tech_ids = ", ".join(str(t.get("technique_id")) for t in techs[:4]) or "n/a"
        hosts = [i["value"] for i in blast if i.get("kind") == "host"][:3]
        # Prefer first/last executive lines when present (still deterministic facts).
        exec_lines = [
            str(e.get("executive_summary") or "").strip()
            for e in timeline
            if str(e.get("executive_summary") or "").strip()
        ]
        if exec_lines:
            lead = exec_lines[0]
            tail = exec_lines[-1] if len(exec_lines) > 1 else None
            mid = (
                f" The path spans {phase_count} cited phase(s)"
                f" (ATT&CK includes {tech_ids})."
            )
            end = (
                f" Immediate host scope includes {', '.join(hosts)}."
                if hosts
                else " Review blast radius for full host/account scope."
            )
            if tail and tail != lead:
                message = f"{lead}{mid} Later: {tail}{end}"
            else:
                message = f"{lead}{mid}{end}"
        else:
            message = (
                f"**{title}** shows {phase_count} reconstructed phase(s) with cited evidence. "
                f"ATT&CK coverage includes {tech_ids}. "
                f"Immediate scope includes hosts {', '.join(hosts) or 'none listed'}; "
                "containment should prioritize credential reset and egress controls."
            )
        return {
            "message": message,
            "citations": cites,
            "panel_focus": PanelFocus.TIMELINE.value,
        }

    # Containment / IR next steps
    if any(k in q for k in ("next 2 hours", "contain", "incident response", "ir team")):
        cites = _blast_cites(context) or _first_cites(context)
        hosts = [i["value"] for i in blast if i.get("kind") == "host"][:4]
        accounts = [i["value"] for i in blast if i.get("kind") == "account"][:4]
        message = (
            f"Next 2 hours for **{title}**: (1) isolate cited hosts "
            f"{', '.join(hosts) or '(review timeline)'}; "
            f"(2) reset/disable accounts {', '.join(accounts) or '(review blast radius)'}; "
            "(3) block anomalous egress tied to exfil phases and preserve cited evidence."
        )
        return {
            "message": message,
            "citations": cites,
            "panel_focus": PanelFocus.BLAST_RADIUS.value,
        }

    # Default: point at Brief chronology (do not dump the panel into chat)
    cites = _timeline_cites(context, limit=_ANCHOR_CITE_LIMIT)
    return {
        "message": _timeline_pointer(title=title, timeline=timeline, role=role),
        "citations": cites,
        "panel_focus": PanelFocus.TIMELINE.value,
    }
