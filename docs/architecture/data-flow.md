# Data Flow Diagrams

**Feature:** 001-incident-investigation · **Updated:** 2026-12-16 (dual LangGraphs, citation resolver, 5-tab Brief stage, chat deep-links)

These DFDs separate **continuous telemetry** (SIEM) from **investigation sessions** (Sentinel Brief). Chat never re-correlates the full pack on every message.

---

## 1. Production — end-to-end data flow

```mermaid
flowchart TB
  subgraph L0["Level 0 — Continuous telemetry (outside Brief)"]
    EDR[Endpoint / EDR]
    ID[Identity / AD]
    NET[Firewall / NetFlow]
    CLOUD[Cloud storage audit]
    MAIL[Email / other - optional]
  end

  subgraph SIEM["SIEM — system of record"]
    ING[Ingest / normalize]
    DET[Detections]
    STORE[(Events + alerts store)]
    ING --> DET
    ING --> STORE
    DET --> STORE
  end

  L0 --> ING

  DET -->|alert / case webhook| BUS[Event bus]
  BUS --> WORK[Investigation worker]
  SCHED[Optional schedule<br/>open-case refresh] --> WORK
  STORE -->|query events + alerts<br/>for window| WORK

  subgraph BRIEF["Sentinel Brief"]
    WORK --> BUILD[Build pipeline]
    BUILD --> STATE[(DynamoDB InvestigationState + TTL)]
    BUILD --> NOTE[Notify · SNS / in-app]

    UI[Angular workspace]
    UI -->|window_start / window_end<br/>open · Refresh · change range| BUILD
    UI --> STATE
    CHAT[Chat Q&A] --> STATE
    CHAT --> NARR[Narrate + verify]
    PANELS[Five panels] --> STATE
    NARR --> UI
  end
```

### Read order
1. Sources stream into the **SIEM** continuously (no login required).
2. SIEM stores events and raises **alerts**.
3. An **alert** (preferred), **schedule** (safety net), or **UI** (open / Refresh / new time window) starts a **build**.
4. Build queries SIEM for `[window_start, window_end]` (entity-scoped when alert-driven), correlates, maps ATT&CK, auto-enriches gaps, verifies, then writes **`InvestigationState`**.
5. Panels and chat **read the cache**; chat narrates and citation-verifies — it does not re-ingest the firehose.

---

## 2. Investigation build (detail) — includes time window

```mermaid
flowchart LR
  TRIG[Trigger] --> ING[ingest_parse<br/>resolve focus ± pad · strip note · integrity]
  ING --> CORR[correlate<br/>incidents · chronology · origins · blast · gaps]
  CORR --> ATK[enrich_attack<br/>ATT&CK STIX catalogue + technique lookup]
  ATK --> ENR[enrich_siem<br/>auto MCP enrichment if gaps exist]
  ENR --> PERS[persist<br/>InvestigationState + evidence_hash + workflow_trace]
  PERS --> UI[Five tabs + chat]
```

| Trigger | Window used |
|---------|-------------|
| UI open (first load) | Focus = pack `collection_window_*` (pad no-op at edges) |
| UI change time range | Focus = user `window_*`; **query** = focus ± `context_pad_minutes` (default 60), clamped → **rebuild** |
| UI Refresh | Same focus + pad → **rebuild** |
| Alert / case webhook | Alert time ± policy lookback/lookforward (same pad idea); entity filters |
| Schedule | Active case windows / last N hours per policy |

**Focus vs query:** UI shows the selected focus; ingest/correlation use the padded query window. Evidence only in the pad is labeled `in_context_pad`.

**Empty window:** state is empty; product shows no invented findings.

**Missed attacks:** correlation produces findings with `origin: investigation` (or `both` when an alert also covers them). That is where Brief surfaces what detections missed — during **build**, not during chat.

---

## 3. Chat and panels (read path)

```mermaid
flowchart TB
  USER[Analyst / CISO] --> AUTH[AuthN / AuthZ]
  AUTH --> UI[Angular 22 SPA]
  UI --> GET[GET /investigations/state<br/>active incident]
  GET --> CACHE[(Cached state)]
  UI --> RES[POST /investigations/citations/resolve<br/>inline SIEM fields + floating overlay]
  RES --> EV[(Loaded evidence)]
  UI --> CHAT[POST /chat]
  CHAT --> PACK[pack: active incident slice<br/>+ role template v1.1.3]
  PACK --> CACHE
  PACK --> AGENT[agent: Bedrock Claude Sonnet]
  AGENT <-->|bounded ReAct<br/>max 4 rounds| TOOLS[tools: read-only MCP<br/>search_events · get_event<br/>list_alerts · lookup_attack_technique]
  AGENT --> VER[verify: fail-closed structured + inline<br/>EVT / ALT / T-ID gate]
  VER -->|retry ≤1 with feedback| AGENT
  VER -->|valid| UI
  VER -->|invalid after retry → HTTP 422| UI
  UI --> P[Brief Chronology · Blast · Provenance · ATT&CK · Gaps]
  P --> CACHE
```

---

## 4. v1 take-home — same shape, fixture-backed

```mermaid
flowchart TB
  PACK[siem_logs_with_scenarios.json] --> API[FastAPI build]
  MOCK[siem_enrichment_mock.json] --> MCP[MCP evidence tools]
  ATK[Bundled ATT&CK STIX] --> API
  UI[Angular · time-range control] -->|window_start / window_end| API
  API --> FILT[Filter by window]
  FILT --> CORR[Correlate + origins]
  CORR --> GAP{Gaps?}
  GAP -->|auto| MCP
  MCP --> CORR
  GAP -->|done| STATE[(DynamoDB InvestigationState + TTL)]
  STATE --> UI
  UI -->|chat| LG[LangGraph narrate + verify]
  LG --> BED[Bedrock]
  LG --> STATE
```

| Production concept | v1 substitute |
|--------------------|---------------|
| Live SIEM store | Packaged JSON evidence |
| Alert webhook / schedule | UI open · Refresh · time-window change |
| Enrichment SIEM API | Mock fixture via MCP |
| Durable InvestigationState store | **DynamoDB on-demand** (+ TTL cache) in AWS; **DynamoDB Local** (`docker-compose.yml`, `DYNAMODB_ENDPOINT_URL=http://localhost:8001`) locally |
| Chat narrator | **Amazon Bedrock** (`us.anthropic.claude-sonnet-4-6`) with bounded ReAct MCP tools |
| Notify analyst | In-app enrichment notice (+ SNS in full prod) |
| Job queue | Optional later — EventBridge → SQS → worker |

**Swap seam:** MCP evidence tools (`search_events`, `list_alerts`, `query_siem_enrichment`) — production points these at the live SIEM API without changing chat/panels.
