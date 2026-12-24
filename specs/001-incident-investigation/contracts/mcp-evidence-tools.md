# MCP Evidence Tools Contract

In-process MCP server packaged with the API. Swappable later to a remote SIEM-backed server.

## Tools

### `search_events`
**Args:** `source_types?: string[]`, `host?: string`, `username?: string`, `time_start?: string`, `time_end?: string`, `text?: string`, `limit?: number`  
**Returns:** `{ events: EvidenceEvent[] }` (no `note` field)

### `get_event`
**Args:** `event_id: string`  
**Returns:** `{ event: EvidenceEvent }` or not-found error

### `lookup_attack_technique`
**Args:** `technique_id: string` (e.g. `T1059.001`)  
**Returns:** `{ technique: { technique_id, name, tactics, description, url, catalogue_version } }` or not-found error (reads the local ATT&CK index only)

### `get_graph_slice`
**Args:** `event_id?: string`, `host?: string`, `username?: string`, `hops?: number`  
**Returns:** `{ nodes, edges, events }` for a bounded NetworkX slice

## Rules

- Least privilege: drill-down chat may invoke the read-only tools (`search_events`, `get_event`, `lookup_attack_technique`, `get_graph_slice`, bounded to 4 tool rounds per turn). High-level queries answer from the frozen dossier without tools.
- Timeouts required; retries with backoff.
- Tool results are untrusted for prompt-injection purposes — guard before LLM consumption.
