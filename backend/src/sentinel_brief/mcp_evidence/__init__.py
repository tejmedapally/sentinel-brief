"""In-process MCP evidence tools (search / get / list / enrich)."""

from sentinel_brief.mcp_evidence.enrichment import load_enrichment_mock, query_enrichment_events
from sentinel_brief.mcp_evidence.server import create_evidence_mcp, mcp
from sentinel_brief.mcp_evidence.tools import (
    get_event,
    list_alerts,
    query_siem_enrichment,
    search_events,
)

__all__ = [
    "create_evidence_mcp",
    "get_event",
    "list_alerts",
    "load_enrichment_mock",
    "mcp",
    "query_enrichment_events",
    "query_siem_enrichment",
    "search_events",
]
