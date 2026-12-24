"""LangSmith tracing helpers — Constitution VIII (no note / golden / secrets)."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from functools import lru_cache
from typing import Any

from langsmith import Client, configure, tracing_context

from sentinel_brief.config import Settings, get_settings

# Keys whose values must never appear in traces (case-insensitive match).
_SECRET_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|authorization|bearer|credential|jwt)",
    re.IGNORECASE,
)
_BLOCKED_KEYS = frozenset({"note"})
_GOLDEN_PATH_RE = re.compile(r"(?:^|[/\\])evals[/\\]golden(?:[/\\]|$)", re.IGNORECASE)

_configured = False


def _is_blocked_key(key: str) -> bool:
    if key.lower() in _BLOCKED_KEYS:
        return True
    return bool(_SECRET_KEY_RE.search(key))


def _redact_string(value: str) -> str:
    if _GOLDEN_PATH_RE.search(value):
        return "[redacted:golden-path]"
    return value


def redact_for_trace(payload: Any) -> Any:
    """
    Recursively strip `note`, secret-looking keys, and golden-eval paths.

    Used as LangSmith Client hide_inputs / hide_outputs / hide_metadata.
    """
    if isinstance(payload, Mapping):
        cleaned: dict[str, Any] = {}
        for key, value in payload.items():
            key_str = str(key)
            if _is_blocked_key(key_str):
                cleaned[key_str] = "[redacted]"
                continue
            cleaned[key_str] = redact_for_trace(value)
        return cleaned
    if isinstance(payload, list):
        return [redact_for_trace(item) for item in payload]
    if isinstance(payload, tuple):
        return tuple(redact_for_trace(item) for item in payload)
    if isinstance(payload, str):
        return _redact_string(payload)
    return payload


def safe_run_metadata(
    *,
    user_id: str | None = None,
    role: str | None = None,
    template_id: str | None = None,
    template_version: str | None = None,
    incident_id: str | None = None,
    investigation_id: str | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build trace metadata allowed by Constitution VIII / research.md."""
    meta: dict[str, Any] = {}
    if user_id is not None:
        meta["user_id"] = user_id
    if role is not None:
        meta["role"] = role
    if template_id is not None:
        meta["template_id"] = template_id
    if template_version is not None:
        meta["template_version"] = template_version
    if incident_id is not None:
        meta["incident_id"] = incident_id
    if investigation_id is not None:
        meta["investigation_id"] = investigation_id
    if extra:
        meta.update({str(k): v for k, v in extra.items()})
    return redact_for_trace(meta)


def _apply_env(settings: Settings) -> None:
    """Align process env with Settings so LangChain auto-trace picks them up."""
    if settings.langsmith_api_key:
        os.environ["LANGSMITH_API_KEY"] = settings.langsmith_api_key
    os.environ["LANGSMITH_TRACING"] = "true" if settings.langsmith_tracing else "false"
    os.environ["LANGSMITH_PROJECT"] = settings.langsmith_project
    if settings.langsmith_endpoint:
        os.environ["LANGSMITH_ENDPOINT"] = settings.langsmith_endpoint
        os.environ["LANGCHAIN_ENDPOINT"] = settings.langsmith_endpoint
    # Compatibility alias still read by some LangChain stacks
    os.environ["LANGCHAIN_TRACING_V2"] = os.environ["LANGSMITH_TRACING"]
    os.environ["LANGCHAIN_PROJECT"] = settings.langsmith_project
    if settings.langsmith_api_key:
        os.environ["LANGCHAIN_API_KEY"] = settings.langsmith_api_key


@lru_cache
def get_langsmith_client() -> Client:
    """Shared Client with redaction hooks (no note/golden/secrets in I/O)."""
    settings = get_settings()
    kwargs: dict[str, Any] = {
        "hide_inputs": redact_for_trace,
        "hide_outputs": redact_for_trace,
        "hide_metadata": redact_for_trace,
    }
    if settings.langsmith_api_key:
        kwargs["api_key"] = settings.langsmith_api_key
    if settings.langsmith_endpoint:
        kwargs["api_url"] = settings.langsmith_endpoint
    return Client(**kwargs)


def langsmith_enabled() -> bool:
    """Return whether remote LangSmith tracing can run in this process."""
    settings = get_settings()
    return bool(settings.langsmith_tracing and settings.langsmith_api_key)


def configure_langsmith(*, force: bool = False) -> bool:
    """
    One-shot process setup for LangSmith.

    Returns whether tracing is enabled. Safe to call without an API key
    (tracing stays off / local-only until key + LANGSMITH_TRACING are set).
    """
    global _configured
    if _configured and not force:
        return langsmith_enabled()

    settings = get_settings()
    _apply_env(settings)

    enabled = langsmith_enabled()
    client = get_langsmith_client() if enabled else None
    configure(
        client=client,
        enabled=enabled,
        project_name=settings.langsmith_project if enabled else None,
    )
    _configured = True
    return enabled


@contextmanager
def investigation_trace_context(
    *,
    user_id: str | None = None,
    role: str | None = None,
    template_id: str | None = None,
    template_version: str | None = None,
    incident_id: str | None = None,
    investigation_id: str | None = None,
    tags: list[str] | None = None,
    enabled: bool | None = None,
    extra: Mapping[str, Any] | None = None,
) -> Iterator[None]:
    """Scoped tracing with safe investigation metadata for graph/tool/LLM runs."""
    configure_langsmith()
    settings = get_settings()
    metadata = safe_run_metadata(
        user_id=user_id,
        role=role,
        template_id=template_id,
        template_version=template_version,
        incident_id=incident_id,
        investigation_id=investigation_id,
        extra=extra,
    )
    trace_enabled = (
        enabled
        if enabled is not None
        else langsmith_enabled()
    )
    with tracing_context(
        project_name=settings.langsmith_project,
        client=get_langsmith_client() if trace_enabled else None,
        enabled=trace_enabled,
        metadata=metadata or None,
        tags=tags,
    ):
        yield
