"""In-process MCP evidence tools (search / get / lookup)."""

from sentinel_brief.mcp_evidence.server import create_evidence_mcp, mcp
from sentinel_brief.mcp_evidence.tools import (
    get_event,
    search_events,
)

__all__ = [
    "create_evidence_mcp",
    "get_event",
    "mcp",
    "search_events",
]
