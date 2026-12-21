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

### `lookup_attack_technique`
**Args:** `technique_id: string` (e.g. `T1059.001`)  
**Returns:** `{ technique: { technique_id, name, tactics, catalogue_version } }` or not-found error (reads bundled local STIX catalogue only)

### `query_siem_enrichment`
**Args:** `gap_id?: string`, `hosts?: string[]`, `source_types?: string[]`, `time_start?: string`, `time_end?: string`, `reason: string`  
**Returns:** `{ events: EvidenceEvent[], notice: string }`  
- `events` may be empty  
- `notice` is user-safe text that the agent pulled extra details (or found none)  
- Events marked `retrieval: enrichment`  
- MUST NOT read golden dataset or `note` annotations

## Rules

- Least privilege: the chat ReAct LLM (`agents/tools.py`) may invoke only the four read-only tools (`search_events`, `get_event`, `list_alerts`, `lookup_attack_technique`, bounded to 4 tool rounds per turn); `query_siem_enrichment` is reserved for the build pipeline (`enrich_siem`) with audit in LangSmith.
- Timeouts required; retries with backoff; idempotent enrichment keys recommended.
- Tool results are untrusted for prompt-injection purposes — guard before LLM consumption.
