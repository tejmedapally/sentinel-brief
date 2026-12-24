# Data Flow Diagrams

**Feature:** 001-incident-investigation · **Updated:** 2026-12-23 (two-phase build: sanitize → canonical parse → correlate/gaps → ATT&CK → dossier verify; chat hydrates the cached dossier)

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

## 2. Investigation build (detail)

```mermaid
flowchart LR
  TRIG[Trigger] --> ING[ingest_sanitize<br/>strip note · SHA-256 · keep every event]
  ING --> PARSE[parse_normalize<br/>OCSF/ECS CanonicalEvent · UTC sort]
  PARSE --> SHQ[detect_sigmahq<br/>unchanged SigmaHQ rules]
  PARSE --> CUS[detect_custom<br/>custom Sigma + correlation rules]
  PARSE --> OUT[detect_outliers<br/>PyOD Isolation Forest · leads only]
  SHQ --> CORR[correlate<br/>rule seeds · NetworkX actor/host/IP graph]
  CUS --> CORR
  OUT --> CORR
  CORR --> BLAST[blast_gaps<br/>connected components · data components · exfiltration status]
  BLAST --> ATK[enrich_attack<br/>techniques from rule hits · attack_index.json]
  ATK --> SYN[synthesize_dossier<br/>LLM writes summary and descriptions only]
  SYN --> VERD[verify_dossier<br/>EVT/T-ID + exfil disclaimer · max 2 retries]
  VERD --> PERS[persist<br/>investigation_dossier.json + CanonicalEvent index]
  PERS --> UI[Five tabs + chat]
```

| Trigger | What is processed |
|---------|-------------|
| UI open (first load) | Every event in the selected incident pack |
| UI Refresh | Same pack, rebuilt |
| Alert / case webhook | Production later: case events (not in v1 take-home) |
| Schedule | Production later |

**Display times:** Brief shows start/end from pack `collection_window_*` when present, otherwise first and last event timestamps. Those times do not filter ingest.

**Empty pack:** state is empty; product shows no invented findings.

**Missed attacks:** correlation produces findings with `origin: investigation` from the pack events. That is where Brief surfaces what detections missed — during **build**, not during chat.

---

## 3. Chat and panels (read path)

```mermaid
flowchart TB
  USER[Analyst / CISO] --> AUTH[AuthN / AuthZ]
  AUTH --> UI[Angular 22 SPA]
  UI --> GET[GET /investigations/state<br/>active incident]
  GET --> CACHE[(Cached state)]
  UI --> LOOK[GET /investigations/events/ID<br/>any event · in incident or not · detections]
  LOOK --> CACHE
  UI --> RES[POST /investigations/citations/resolve<br/>inline SIEM fields + floating overlay]
  RES --> EV[(Loaded evidence)]
  UI --> CHAT[POST /chat]
  CHAT --> HYD[hydrate: cached dossier<br/>+ canonical event index]
  HYD --> CACHE
  HYD --> ROUTE[route: high-level vs drill-down]
  ROUTE --> AGENT[agent: Bedrock Claude Sonnet]
  AGENT <-->|drill-down only<br/>max 4 rounds| TOOLS[tools: read-only MCP<br/>search_events · get_event<br/>lookup_attack_technique · get_graph_slice]
  AGENT --> VER[verify: fail-closed structured + inline<br/>EVT / T-ID gate]
  VER -->|retry ≤1 with feedback| AGENT
  VER -->|valid| UI
  VER -->|invalid after retry → HTTP 422| UI
  UI --> P[Brief Chronology · Blast · ATT&CK · Gaps]
  P --> CACHE
```

---

## 4. v1 take-home — same shape, fixture-backed

```mermaid
flowchart TB
  PACK[siem_logs.json] --> API[FastAPI build]
  ATK[Slim ATT&CK index] --> API
  UI[Angular · investigation dropdown] -->|pack_name · open · Refresh| API
  API --> ING[Sanitize + canonical parse]
  ING --> CORR[Seed + chain correlate + data-component gaps]
  CORR --> STATE[(DynamoDB InvestigationState + TTL)]
  STATE --> UI
  UI -->|chat| LG[LangGraph narrate + verify]
  LG --> BED[Bedrock]
  LG --> STATE
```

| Production concept | v1 substitute |
|--------------------|---------------|
| Live SIEM store | Packaged JSON evidence |
| Alert webhook / schedule | UI open · Refresh |
| Durable InvestigationState store | **DynamoDB on-demand** (+ TTL cache) in AWS; **DynamoDB Local** (`docker-compose.yml`, `DYNAMODB_ENDPOINT_URL=http://localhost:8001`) locally |
| Chat narrator | **Amazon Bedrock** (`us.anthropic.claude-sonnet-4-6`) with bounded ReAct MCP tools |
| Job queue | Optional later — EventBridge → SQS → worker |

**Swap seam:** MCP evidence tools (`search_events`, `get_event`, `lookup_attack_technique`) — production points these at the live SIEM API without changing chat/panels. A later SIEM JSON is cached as a second investigation.
