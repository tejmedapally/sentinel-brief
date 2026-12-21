"""In-process FastMCP evidence server (contracts/mcp-evidence-tools.md)."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from sentinel_brief.mcp_evidence import tools as evidence_tools

mcp = FastMCP(
    name="sentinel-brief-evidence",
    instructions=(
        "Read-only SIEM evidence tools for Sentinel Brief. "
        "Never invent event or alert IDs. Results contain no note annotations."
    ),
)


@mcp.tool(
    name="search_events",
    description="Search primary SIEM events by source type, host, user, time, or text.",
)
def search_events(
    source_types: list[str] | None = None,
    host: str | None = None,
    username: str | None = None,
    time_start: str | None = None,
    time_end: str | None = None,
    text: str | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    return evidence_tools.search_events(
        source_types=source_types,
        host=host,
        username=username,
        time_start=time_start,
        time_end=time_end,
        text=text,
        limit=limit,
    )


@mcp.tool(
    name="get_event",
    description="Fetch a single evidence event by event_id.",
)
def get_event(event_id: str) -> dict[str, Any]:
    return evidence_tools.get_event(event_id=event_id)


@mcp.tool(
    name="list_alerts",
    description="List preserved source alerts; optionally filter by scenario_id.",
)
def list_alerts(scenario_id: str | None = None) -> dict[str, Any]:
    return evidence_tools.list_alerts(scenario_id=scenario_id)


@mcp.tool(
    name="query_siem_enrichment",
    description=(
        "Request extra SIEM details for a coverage gap. "
        "May return an empty event list with a user-safe notice."
    ),
)
def query_siem_enrichment(
    reason: str,
    gap_id: str | None = None,
    hosts: list[str] | None = None,
    source_types: list[str] | None = None,
    time_start: str | None = None,
    time_end: str | None = None,
) -> dict[str, Any]:
    return evidence_tools.query_siem_enrichment(
        reason=reason,
        gap_id=gap_id,
        hosts=hosts,
        source_types=source_types,
        time_start=time_start,
        time_end=time_end,
    )


@mcp.tool(
    name="lookup_attack_technique",
    description="Look up a MITRE ATT&CK technique ID (e.g. T1059.001) in the bundled local STIX catalogue.",
)
def lookup_attack_technique(technique_id: str) -> dict[str, Any]:
    return evidence_tools.lookup_attack_technique(technique_id=technique_id)


def create_evidence_mcp() -> FastMCP:
    """Return the shared in-process MCP server instance."""
    return mcp
