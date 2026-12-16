# Data Flow Diagrams

**Feature:** 001-incident-investigation · **Updated:** 2026-12-12 (user-selectable time window)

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
  TRIG[Trigger] --> WIN[Resolve focus window]
  WIN --> PAD[Apply context pad<br/>default ±60m · clamp]
  PAD --> FILT[Filter events + alerts<br/>in query window · label pad]
  FILT --> STRIP[Strip note · integrity check]
  STRIP --> CORR[Deterministic correlate<br/>timeline · incidents · origins · blast radius]
  CORR --> GAP{Coverage gaps?}
  GAP -->|yes| ENR[MCP SIEM enrich]
  ENR --> CORR
  GAP -->|no| ATK[ATT&CK map from catalogue]
  ATK --> STATE[(InvestigationState<br/>window_start · window_end · evidence_hash)]
  STATE --> UI[Panels + chat]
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
  AUTH --> UI[Angular SPA]
  UI --> GET[GET InvestigationState<br/>active incident]
  GET --> CACHE[(Cached state)]
  UI --> CHAT[POST chat]
  CHAT --> PACK[Context packer<br/>incident slice + role template]
  PACK --> CACHE
  PACK --> LLM[Bedrock narrate]
  LLM --> VER[Citation verifier<br/>fail-closed]
  VER --> UI
  UI --> P[Timeline · blast radius · provenance · ATT&CK · gaps]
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
| Durable InvestigationState store | **DynamoDB on-demand** (+ TTL cache); same shape as production |
| Notify analyst | In-app enrichment notice (+ SNS in full prod) |
| Job queue | Optional later — EventBridge → SQS → worker |

**Swap seam:** MCP evidence tools (`search_events`, `list_alerts`, `query_siem_enrichment`) — production points these at the live SIEM API without changing chat/panels.
