"""Check the LLM's incident summary against the code-written one it rewrites."""

from __future__ import annotations

import re

_NAME_OR_NUMBER_RE = re.compile(r"[\w.$-]*\d[\w.$-]*")
_DOUBTS = (
    "not confirm",
    "unconfirmed",
    "cannot confirm",
    "can't confirm",
    "no network record",
    "not been confirmed",
    "not verified",
    "no matching",
)
# Words that go past the logs: an entry method nobody saw, or access told as theft.
_GUESSES = (
    "phish",
    "malicious email",
    "vulnerab",
    "insider",
    "ransom",
    "extract",
    "stole",
    "harvest",
    "dumped",
    "exfiltrated",
)
_MAX_CHARS = 900


def _tokens(text: str) -> set[str]:
    return {match.strip(".-").lower() for match in _NAME_OR_NUMBER_RE.findall(text)}


def _has_doubt(text: str) -> bool:
    return any(phrase in text.lower() for phrase in _DOUBTS)


def summary_problem(text: str, *, source: str) -> str | None:
    """Why this rewrite can't be shown, or None when it stays inside its source."""
    if not text:
        return "empty"
    if len(text) > _MAX_CHARS:
        return "too long"
    added = _tokens(text) - _tokens(source)
    if added:
        return f"names or numbers not in the source: {sorted(added)}"
    if _has_doubt(source) and not _has_doubt(text):
        return "dropped the doubt about whether data left"
    guessed = [word for word in _GUESSES if word in text.lower() and word not in source.lower()]
    if guessed:
        return f"guessed: {guessed}"
    return None
