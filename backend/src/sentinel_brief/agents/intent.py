"""Deterministic chat intent and persona routing."""

from __future__ import annotations

from sentinel_brief.models import UserRole

_CONTAINMENT_TOKENS = (
    "contain",
    "isolate",
    "next step",
    "playbook",
    "what should we do",
    "remediat",
)
_DRILLDOWN_TOKENS = (
    "exact",
    "command",
    "command line",
    "raw log",
    "show me",
    "file-srv",
    "event id",
    "evt-",
)
_EXECUTIVE_TOKENS = (
    "business",
    "executive",
    "impact",
    "risk",
    "brief me",
    "summary",
    "board",
)


def classify_query_type(message: str, role: UserRole) -> str:
    """Return executive_summary, technical_drilldown, or containment_playbook."""
    text = message.strip().lower()
    if any(token in text for token in _CONTAINMENT_TOKENS):
        return "containment_playbook"
    if any(token in text for token in _DRILLDOWN_TOKENS):
        return "technical_drilldown"
    if any(token in text for token in _EXECUTIVE_TOKENS):
        return "executive_summary"
    if role == UserRole.CISO:
        return "executive_summary"
    return "technical_drilldown"


def route_persona(role: UserRole, message: str) -> dict[str, str]:
    query_type = classify_query_type(message, role)
    depth = "executive" if role == UserRole.CISO or query_type == "executive_summary" else "technical"
    path = "high_level" if query_type == "executive_summary" else "drill_down"
    return {
        "persona": role.value,
        "query_type": query_type,
        "depth": depth,
        "path": path,
    }


def infer_panel_focus(message: str) -> str | None:
    """Map a clear question onto the panel that should open. Ambiguous questions stay unset."""
    text = message.strip().lower()
    if any(token in text for token in ("gap", "coverage", "log coverage")):
        return "gaps"
    if any(token in text for token in ("att&ck", "mitre", "technique")):
        return "attack"
    if any(
        token in text
        for token in (
            "blast radius",
            "user account",
            "compromised",
            "internal host",
            "affected host",
            "contain",
        )
    ):
        return "blast_radius"
    if any(
        token in text
        for token in (
            "timeline",
            "initial access",
            "exfil",
            "executive summary",
            "board briefing",
        )
    ):
        return "timeline"
    return None
