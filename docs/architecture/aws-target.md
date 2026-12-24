# AWS Target Architecture (CCAR-P Reference)

**Audience:** Cloud / AI solution review (CCAR-P style)  
**Product:** Sentinel Brief — cited SIEM investigation workspace  
**Date:** 2026-12-12

Production-shaped architecture: edge → APIM → app/agents → **databases** → **messaging** → SIEM/Bedrock.  
**MVP** uses the same data/messaging *patterns* with a **cost-efficient DynamoDB** store (see §3).

---

## 1. Context

| Concern | Decision |
|---------|----------|
| System of record for telemetry | Customer **SIEM** — not Brief |
| App database + investigation cache | **Amazon DynamoDB (on-demand)** — MVP and production default |
| Object store | **S3** — SPA, evidence packs / exports, ATT&CK bundle |
| Messaging | **EventBridge** (alerts/schedule) → **SQS** (jobs) → worker; **SNS** (analyst notify) |
| Model plane | **Bedrock** (Claude) + **Bedrock Guardrails** |
| Agent runtime | **LangGraph** on API Lambda + dedicated **worker** Lambda |
| Edge / APIM | **CloudFront + WAF** → **API Gateway HTTP API** |
| UI | **Angular SPA** on **S3 + CloudFront** |
| Trust | Fail-closed citation verifier; golden eval gate |

---

## 2. Production architecture (services, data, messaging)

```mermaid
flowchart TB
  subgraph USERS["Users"]
    SOC[SOC analyst]
    CISO[CISO]
  end

  subgraph EDGE["Edge"]
    R53[Route 53]
    WAF[AWS WAF]
    CF[CloudFront]
    S3UI[(S3 - Angular SPA)]
  end

  subgraph APIM["API management"]
    APIGW[API Gateway HTTP API]
    COG[Cognito JWT authorizer]
  end

  subgraph APP["Compute - agents and API"]
    API[Lambda FastAPI<br/>build on demand · chat · state read]
    WORK[Lambda worker<br/>LangGraph build pipeline]
    GR[App guardrails<br/>citation verify]
    MCP[MCP evidence tools]
  end

  subgraph MSG["Messaging"]
    EB[EventBridge<br/>SIEM alerts / cases]
    SCH[EventBridge Scheduler<br/>open-case refresh]
    SQS[(SQS<br/>investigation jobs)]
    DLQ[(SQS DLQ)]
    SNS[SNS<br/>case-ready notify]
  end

  subgraph DB["Databases and stores"]
    DDB_APP[(DynamoDB - app<br/>users · sessions · metadata)]
    DDB_STATE[(DynamoDB - InvestigationState<br/>+ TTL cache)]
    S3EV[(S3 - evidence · ATT&CK)]
    SM[Secrets Manager / SSM]
  end

  subgraph AI["AI"]
    BR[Bedrock Claude]
    BRG[Bedrock Guardrails]
    LS[LangSmith]
  end

  subgraph EXT["External"]
    SIEM[Customer SIEM<br/>events + alerts SoR]
  end

  subgraph OBS["Ops"]
    CW[CloudWatch]
    BUD[AWS Budgets]
  end

  SOC --> R53
  CISO --> R53
  R53 --> CF
  CF --> WAF
  WAF --> S3UI
  CF -->|API HTTPS| APIGW
  WAF --> APIGW
  APIGW --> COG
  APIGW --> API

  SIEM -->|alert / case events| EB
  EB --> SQS
  SCH --> SQS
  SQS --> WORK
  SQS -.-> DLQ
  WORK --> SNS

  API --> MCP
  WORK --> MCP
  MCP -->|windowed query| SIEM

  API --> GR
  WORK --> GR
  API --> BR
  WORK --> BR
  BR --> BRG
  API --> LS
  WORK --> LS

  API --> DDB_APP
  API --> DDB_STATE
  WORK --> DDB_STATE
  API --> S3EV
  WORK --> S3EV
  API --> SM
  WORK --> SM

  API --> CW
  WORK --> CW
  APIGW --> CW
  SQS --> CW
  BUD --> CW
```

### How production runs (one paragraph)

Sources stream into the **SIEM**. Alerts land on **EventBridge**, land as jobs on **SQS**, and the **worker** queries the SIEM for the time window, builds a cited investigation, writes **`InvestigationState` to DynamoDB**, and publishes **SNS** when the case is ready. Analysts hit **CloudFront + WAF → API Gateway → FastAPI Lambda**; panels and chat **read DynamoDB**. UI Refresh / custom time window runs the same build path on the API Lambda and overwrites the cached state.

---

## 3. MVP data choice — cheap app DB + cache

**Pick: Amazon DynamoDB, on-demand capacity, single-table (or two logical tables).**

| Need | MVP design | Why cheap |
|------|------------|-----------|
| App DB (users, session/JWT metadata, investigation index) | DynamoDB on-demand | No idle instance; pennies at demo traffic |
| Investigation cache (`InvestigationState`) | Same DynamoDB; item TTL (e.g. 24–72h) | No ElastiCache / no always-on Redis |
| Hot read after build | Optional short Lambda memory reuse; **source of truth = DynamoDB** | Survives cold starts |
| Evidence files / ATT&CK | S3 (or packaged in image for local) | Near-zero idle |
| Messaging (when enabling background builds) | SQS standard + EventBridge | Pay per event; no broker VM |
| **Not for MVP** | RDS/Aurora, ElastiCache, OpenSearch | Idle $ and ops without scale need |

**Rejected for MVP**

| Option | Why not |
|--------|---------|
| In-memory only on Lambda | Lost on cold start; broken multi-instance; not production-shaped |
| SQLite on EFS | Extra mount/ops; weaker multi-writer story |
| RDS Postgres | Idle cost vs constitution near-zero idle |
| ElastiCache Redis | Idle node cost; overkill for session-sized JSON state |

**Local/dev:** DynamoDB Local via Docker (`docker compose up -d`, `DYNAMODB_ENDPOINT_URL=http://localhost:8001`); AWS deploy leaves `DYNAMODB_ENDPOINT_URL` blank to use managed Amazon DynamoDB.

---

## 4. Data & messaging inventory

### Databases / stores

| Store | Keys / contents | Writers | Readers |
|-------|-----------------|---------|---------|
| **DynamoDB `app`** | User profiles (if not Cognito-only), role, session denylist/refresh meta | API | API |
| **DynamoDB `investigation`** | `investigation_id`, `window_*`, `evidence_hash`, full `InvestigationState` JSON (or S3 pointer), `ttl` | API, worker | API (panels, chat) |
| **S3 evidence** | SIEM export packs, enrichment fixtures (MVP), ATT&CK index version | Deploy / refresh job | API, worker, MCP |
| **S3 UI** | Angular static assets | CI/CD | CloudFront |
| **Secrets Manager / SSM** | JWT secret (MVP), Bedrock/LangSmith keys if not IAM-only | Ops | API, worker |

### Messaging

| Bus | Payload | Producer | Consumer |
|-----|---------|----------|----------|
| **EventBridge** `siem.alerts` | Alert/case id, severity, entities, suggested window | SIEM integration | Rule → SQS |
| **EventBridge Scheduler** | Refresh open investigations | Cron/rate | SQS |
| **SQS** `investigation-jobs` | `trigger` (alert\|schedule\|manual), window, entities | EventBridge, API (optional enqueue) | Worker Lambda |
| **SQS DLQ** | Failed jobs | SQS redrive | Ops alarm |
| **SNS** `case-ready` | Investigation id, severity, deep link | Worker after successful put | Email/Slack/SOC tooling |

MVP can omit EventBridge/SNS until background builds are enabled; **DynamoDB + S3 remain from day one** so the app is production-shaped.

---

## 5. Sequence — alert-driven build (production)

```mermaid
sequenceDiagram
  participant Src as Source systems
  participant SIEM as SIEM
  participant EB as EventBridge
  participant Q as SQS
  participant W as Worker Lambda
  participant MCP as MCP evidence
  participant BR as Bedrock + Guardrails
  participant DDB as DynamoDB
  participant SNS as SNS
  participant API as API Lambda
  participant UI as Angular SPA

  Src->>SIEM: Stream events
  SIEM->>SIEM: Detect → alert
  SIEM->>EB: Alert event
  EB->>Q: investigation-jobs message
  Q->>W: Deliver
  W->>MCP: Query events+alerts for window
  MCP->>SIEM: Scoped query
  SIEM-->>MCP: Evidence slice
  W->>W: Correlate · origins · ATT&CK · enrich · verify
  W->>BR: Optional narrate assist
  BR-->>W: Guardrailed output
  W->>DDB: Put InvestigationState + TTL
  W->>SNS: case-ready
  UI->>API: Open case / chat
  API->>DDB: Get InvestigationState
  API->>BR: Chat narrate from state
  API-->>UI: Cited answer + panels
```

---

## 6. Sequence — interactive UI (time window)

```mermaid
sequenceDiagram
  participant U as User
  participant CF as CloudFront + WAF
  participant GW as API Gateway
  participant API as FastAPI Lambda
  participant DDB as DynamoDB
  participant BR as Bedrock

  U->>CF: Set focus window / Refresh
  CF->>GW: POST /investigations/build<br/>focus + context_pad_minutes
  GW->>API: AuthZ
  API->>API: query=focus±pad · filter · label pad · correlate · enrich · verify
  API->>DDB: Put InvestigationState + TTL
  API-->>U: State + pad notice + enrichment notice

  U->>CF: Chat question
  CF->>GW: POST /chat
  GW->>API: Role + incident
  API->>DDB: Get InvestigationState
  API->>BR: Narrate from state
  API->>API: Citation verifier
  API-->>U: Cited answer
```

---

## 7. Control map

| Layer | Control | Implementation |
|-------|---------|----------------|
| Edge | DDoS / OWASP | **WAF** on CloudFront + API Gateway |
| APIM | Throttle, JWT | **API Gateway** + Cognito (MVP: JWT authorizer / seeded users) |
| Data | Encryption, least privilege | DynamoDB/S3 **KMS**; IAM per Lambda |
| Messaging | Durability, poison messages | SQS + **DLQ** + CloudWatch alarm |
| Model | Prompt/PII policy | **Bedrock Guardrails** |
| App | Hallucinated evidence | Citation verifier fail-closed |
| Cache hygiene | Stale investigations | DynamoDB **TTL**; Refresh / new window overwrites |
| Cost | Spend caps | **Budgets**, on-demand DynamoDB, no RDS/Redis idle |

---

## 8. MVP deploy vs full production

```mermaid
flowchart LR
  subgraph MVP["MVP - cost efficient"]
    CF1[CloudFront + S3]
    FU[Lambda Function URL<br/>or HTTP API]
    DDB1[(DynamoDB on-demand<br/>app + state cache)]
    S3F[S3 / packaged fixtures]
    BR1[Bedrock]
  end

  subgraph PROD["Production add-ons"]
    WAF2[WAF]
    COG2[Cognito]
    EB2[EventBridge]
    SQS2[SQS + DLQ]
    SNS2[SNS]
    WK2[Worker Lambda]
    BRG2[Bedrock Guardrails]
  end

  CF1 --> WAF2
  FU --> COG2
  FU --> WK2
  DDB1 -.->|same tables| WK2
  S3F -.->|MCP → live SIEM| WK2
  BR1 --> BRG2
  EB2 --> SQS2 --> WK2
  WK2 --> SNS2
```

| Concern | MVP | Production add-on |
|---------|-----|-------------------|
| UI | S3 + CloudFront | + WAF |
| API | Function URL or HTTP API | + WAF, Cognito, stricter stages |
| **App DB + cache** | **DynamoDB on-demand + TTL** | Same; GSIs as needed |
| Worker / queue | Optional (API does builds) | EventBridge + SQS + worker + DLQ |
| Notify | In-app notice | SNS → SOC channel |
| Evidence | Fixtures via MCP | Live SIEM |
| Guardrails | App verifier | + Bedrock Guardrails |

---

## 9. Where things run

| Component | Runs on |
|-----------|---------|
| Web app | S3 + CloudFront |
| API / on-demand build / chat | Lambda (FastAPI) |
| Background investigation | Worker Lambda ← SQS |
| LangGraph agents | Inside API/worker Lambda; models on Bedrock |
| App DB + investigation cache | **DynamoDB** |
| Evidence / ATT&CK objects | **S3** |
| Alert & schedule messages | **EventBridge → SQS** |
| Case-ready messages | **SNS** |
| Secrets | Secrets Manager / SSM Parameter Store |

---

## 10. Trust boundaries

```mermaid
flowchart TB
  subgraph TB1["Public internet"]
    Browser[Browser]
  end

  subgraph TB2["AWS edge"]
    WAF2[WAF]
    CF2[CloudFront]
    GW2[API Gateway]
  end

  subgraph TB3["App account"]
    API3[API + worker]
    DDB3[(DynamoDB)]
    SQS3[(SQS)]
    S3_3[(S3)]
  end

  subgraph TB4["Model"]
    BR3[Bedrock + Guardrails]
  end

  subgraph TB5["Customer SIEM"]
    SIEM3[SIEM API]
  end

  Browser --> WAF2 --> CF2 --> GW2 --> API3
  API3 --> DDB3
  API3 --> SQS3
  API3 --> S3_3
  API3 --> BR3
  API3 -->|MCP TLS| SIEM3
```

Evidence leaves the SIEM only via **scoped window queries**. Model output is never treated as evidence without **citation verification**. DynamoDB holds the cited investigation cache the UI trusts.
