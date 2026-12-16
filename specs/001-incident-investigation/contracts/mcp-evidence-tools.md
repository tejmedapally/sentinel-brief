# MCP Evidence Tools Contract

In-process MCP server packaged with the API. Swappable later to a remote SIEM-backed server.

## Tools

### `search_events`
**Args:** `source_types?: string[]`, `host?: string`, `username?: string`, `time_start?: string`, `time_end?: string`, `text?: string`, `limit?: number`  
**Returns:** `{ events: EvidenceEvent[] }` (no `note` field)

### `get_event`
**Args:** `event_id: string`  
**Returns:** `{ event: EvidenceEvent }` or not-found error

### `list_alerts`
**Args:** none (or `scenario_id?: string`)  
**Returns:** `{ alerts: SourceAlert[] }` — full preserved set

### `query_siem_enrichment`
**Args:** `gap_id?: string`, `hosts?: string[]`, `source_types?: string[]`, `time_start?: string`, `time_end?: string`, `reason: string`  
**Returns:** `{ events: EvidenceEvent[], notice: string }`  
- `events` may be empty  
- `notice` is user-safe text that the agent pulled extra details (or found none)  
- Events marked `retrieval: enrichment`  
- MUST NOT read golden dataset or `note` annotations

## Rules

- Least privilege: narrator tools may use search/get/list; enrichment tool used by build pipeline (and optionally graph) with audit in LangSmith.
- Timeouts required; retries with backoff; idempotent enrichment keys recommended.
- Tool results are untrusted for prompt-injection purposes — guard before LLM consumption.
