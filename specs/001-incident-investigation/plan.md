# Implementation Plan: Incident Investigation Brief

**Branch**: `001-incident-investigation` (merged/checkpointed on `main`) | **Date**: 2026-12-16 | **Spec**: [spec.md](./spec.md)

**Note**: Synced with the implemented codebase via `/speckit-plan`. Design artifacts: [research.md](./research.md), [data-model.md](./data-model.md), [contracts/](./contracts/), [quickstart.md](./quickstart.md).

## Summary

**Sentinel Brief** is an authenticated Angular + FastAPI investigation workspace over the Meridian Health Partners synthetic SIEM pack: cited multi-incident chronology (**Attack Brief**), **Blast**, **Provenance**, **ATT&CK**, and **Gaps** tabs, a user-selectable focus time window (default = full collection range, ±60m context pad), and role-aware chat with deep-linking (`panel_focus`, `focus_target`, chronology phase selection) and a floating citation-detail overlay. Deterministic Python correlates events/alerts, builds technical + executive phase summaries, and maps bundled ATT&CK techniques; two LangGraph workflows orchestrate deterministic investigation builds (`ingest_parse → correlate → enrich_attack → enrich_siem → persist`) and cyclic chat Q&A (`pack → agent ⇄ tools (max 4 rounds) → verify (+1 retry, fail-closed 422)`) over Claude Sonnet on Amazon Bedrock via in-process MCP evidence tools; LangSmith traces runs; a golden eval harness gates quality.

## Technical Context

**Language/Version**: Python 3.12+ (backend, managed with `uv`); TypeScript 6.x / Angular 22.3 (frontend, standalone components + signals)

**Primary Dependencies**:
- Backend: FastAPI, Uvicorn, Mangum (+ AWS Lambda Web Adapter in Docker), Pydantic v2 / `pydantic-settings`, LangGraph, `langchain-aws` (Bedrock), `mcp` + `langchain-mcp-adapters`, LangSmith, `passlib[argon2]`, `PyJWT`, `boto3`
- Frontend: Angular 22.3 (`@angular/core`, `@angular/router`, `@angular/common`, `@angular/forms`), RxJS 7.8, custom CSS theme tokens (`frontend/src/styles/theme.css`)

**Storage**: **DynamoDB on-demand** repositories (`storage.py`, TTL cache for `InvestigationState` + app users/sessions), using **DynamoDB Local** via Docker (`DYNAMODB_ENDPOINT_URL=http://localhost:8001`) for local dev and managed Amazon DynamoDB in AWS; packaged SIEM/enrichment JSON and bundled ATT&CK data under `data/`. No RDS/ElastiCache in v1.

**Testing**: `pytest` (+ `pytest-asyncio`) in `backend/tests/`; Angular unit tests via Vitest (`npm test`); golden eval CLI (`uv run sentinel-brief-eval` / `uv run python -m sentinel_brief.scripts.run_eval` / `evals/run_eval.py`)

**Target Platform**: Local Windows/macOS/Linux for dev; AWS (Lambda Function URL or HTTP API + Mangum, DynamoDB, S3, CloudFront, Bedrock, Budgets; prod add WAF, EventBridge, SQS, SNS, Cognito) for deploy

**Project Type**: Web application (Angular SPA + FastAPI API) with LangGraph workflows and in-process MCP evidence module

**Performance Goals**: Warm Q&A p95 ≤ 30s; cold investigation rebuild ≤ 90s; cached Appendix A answers ≤ 3s; never skip verifier

**Constraints**: Accuracy → cost → latency; strip `note` at ingest; immutable evidence files; near-zero idle; pin Bedrock model IDs (`BEDROCK_MODEL_ID_NARRATE`, `BEDROCK_MODEL_ID_LIGHT`); no always-on ALB/provisioned concurrency unless justified

**Scale/Scope**: ~261 events + alerts (242 base events ⊂ expanded pack); 3 incidents (`main`, `SCN-2026-0611-002`, `SCN-2026-0612-003`); 2 roles (`soc_analyst`, `ciso`); 10 Appendix A questions; single-tenant demo

## Constitution Check

*GATE: Verified before Phase 0 and re-verified after post-implementation sync (2026-12-16).*

| Gate | Status | Notes |
|------|--------|-------|
| I Evidence-cited claims | PASS | Fail-closed citation verifier (`guardrails/citations.py`) + citation resolution endpoint (`/investigations/citations/resolve`) |
| II Honest uncertainty | PASS | Explicit `CoverageGap` entities, confidence + `confidence_reason` on findings, fail-closed non-confirmation (e.g. `GAP-NO-EMAIL`) |
| III Deterministic correlate + LangGraph/MCP | PASS | Correlation, timeline (`summary` + `executive_summary`), ATT&CK lookup are deterministic Python; two LangGraph graphs + MCP evidence tools (`mcp_evidence/`) |
| IV Alerts + origin | PASS | Source alerts preserved verbatim; `origin` ∈ `{source_system, investigation, both}`; incident picker separates scenarios |
| V Immutable evidence / no note leak | PASS | Base dataset integrity check (`evals/checks/integrity.py`); `note` stripped on ingest & rejected by Pydantic validators (`test_no_note_leak.py`); redacted from traces |
| VI Golden eval | PASS | `evals/` + single command (`uv run sentinel-brief-eval`); runtime isolated from `evals/golden/` |
| VII Modular / YAGNI | PASS | Swappable storage, auth, MCP, ATT&CK, and prompt boundaries; Complexity Tracking below |
| VIII LangSmith | PASS | `@traceable` + `investigation_trace_context` with `user_id`, `role`, `template_id`/`version`; redacts `note`/secrets |
| IX Guardrails fail-closed | PASS | `verify_assistant_citations` (structured citations + inline `EVT-*`/`ALT-*`/`T####` prose check, max 1 retry then HTTP 422) + `sanitize_tool_payload` |
| X Auth + 2 roles | PASS | Seeded Argon2-hashed accounts (`analyst`, `ciso`) + Bearer JWT + logout denylist; versioned role prompt templates (`v1.1.3`) |
| XI Mock SIEM enrichment | PASS | Auto-enrichment via MCP `query_siem_enrichment` against `data/siem_enrichment_mock.json` + user-visible enrichment notice disclosure |
| XII Measure before claim | PASS | `observability/metrics.py` `timed_section` hooks in build/eval paths |
| NFR order accuracy>cost>latency | PASS | Pinned Bedrock Sonnet/Haiku inference profiles; session-cached state; verifier never bypassed |
| CCAR-P / engineering standards | PASS | Aligned with `docs/engineering-standards.md`, `docs/architecture/`, and ADRs 0001–0003 |

**Post-Sync Check (2026-12-16):** PASS — `agents/graph.py` runs the bounded ReAct MCP tool loop (`agent ⇄ tools`, max 4 rounds) on Amazon Bedrock Claude Sonnet (`us.anthropic.claude-sonnet-4-6`) with the fail-closed inline+structured verifier (+1 self-correction retry) and versioned role prompt templates (`soc_analyst.md` / `ciso.md` v1.1.3).

## Project Structure

### Documentation (this feature)

```text
specs/001-incident-investigation/
├── spec.md                  # Requirements + post-implementation refinements
├── plan.md                  # This file (synced 2026-12-16)
├── research.md              # Architecture & UX decisions
├── data-model.md            # Domain & API DTO entities
├── quickstart.md            # Local run + validation scenarios + eval gate
├── contracts/
│   ├── api-openapi.yaml
│   ├── mcp-evidence-tools.md
│   └── investigation-state.schema.json
├── checklists/
│   └── requirements.md
└── tasks.md                 # Implementation checklist (T001–T069 complete)
```

### Source Code (repository root)

```text
backend/
├── pyproject.toml
├── Dockerfile               # uv + Python 3.12 + AWS Lambda Web Adapter + uvicorn
├── run_debug.py
├── src/sentinel_brief/
│   ├── config.py            # Settings (.env), pinned Bedrock inference profiles, DynamoDB config
│   ├── lambda_handler.py    # Mangum entry for API Gateway / Lambda
│   ├── models.py            # Consolidated Pydantic v2 domain models & enums
│   ├── auth.py              # Argon2 passwords, HS256 JWT, seeded users, login/logout
│   ├── ingest.py            # `note` stripping, pack loader/hashing, focus/pad windowing
│   ├── storage.py           # DynamoDB repositories (local Docker + AWS) + table bootstrap + factory
│   ├── api/                 # main.py (/health, CORS), deps.py, routes_auth.py, routes_investigations.py, routes_chat.py
│   ├── correlate/           # build.py, timeline.py, incidents.py, origins.py, blast_radius.py, gaps.py, enrich.py, citations.py
│   ├── attack/              # catalogue.py, map_findings.py
│   ├── mcp_evidence/        # server.py, store.py, tools.py, enrichment.py
│   ├── agents/              # investigation_graph.py, graph.py, context.py, tools.py, workflow_trace.py, prompts/{loader.py,soc_analyst.md,ciso.md}
│   ├── guardrails/          # citations.py, tool_guards.py
│   ├── observability/       # langsmith.py, metrics.py
│   └── scripts/             # run_eval.py (`sentinel-brief-eval` CLI)
├── tests/
│   └── unit/{conftest.py,test_chat_graph.py,test_no_note_leak.py,test_storage.py}
└── scripts/
    ├── debug-api.ps1
    └── refresh_attack.py

frontend/
├── package.json             # Angular 22.3, TypeScript 6, Vitest
├── src/app/
│   ├── core/                # api.config.ts, auth/{auth.guard,auth.interceptor,auth.models,auth.service,login.page,token.store}
│   ├── features/workspace/
│   │   ├── workspace.page.{ts,html,css}   # Rail (Focus → Incident → Enrichment), Chat, 5-tab Stage, shared CitationDrawer overlay
│   │   ├── investigation.store.ts         # Signals for state, panel focus, citation/entity deep-links, maximize
│   │   ├── chat-panel.component.ts        # Chat UI, inline links, multi-View actions, citation overlay trigger
│   │   ├── chat-links.ts                  # Parses assistant prose + citation refs into clickable nav/cite segments
│   │   ├── incident-picker.component.ts
│   │   ├── time-window.component.ts
│   │   ├── timeline-techniques.ts         # Step-scoped ATT&CK, Blast, and Gap joins via citation overlap
│   │   ├── empty-state.component.ts
│   │   └── panels/
│   │       ├── attack-brief.component.ts  # Brief tab: situation lead, chronology spine, step scope
│   │       ├── blast-panel.component.ts   # Blast tab: host/account spine + entity deep-link
│   │       ├── provenance-panel.component.ts
│   │       ├── attack-panel.component.ts  # ATT&CK tab: technique spine + technique deep-link
│   │       └── gaps-panel.component.ts
│   └── shared/
│       ├── api/             # auth.api, chat.api, investigations.api, sentinel-brief.api, models
│       ├── attack/          # catalogue.ts
│       ├── datetime.ts      # Consistent AM/PM date formatting constants
│       ├── source.ts        # Source normalization + label helpers
│       └── ui/              # citation-drawer (floating overlay), citation-drawer.service, cite-chip, panel-shell, resolved-events-list, source-legend, technique-chip
└── src/styles/theme.css     # Theme tokens + source colors + styled scrollbars

data/
├── siem_logs.json
├── siem_logs_with_scenarios.json
├── siem_enrichment_mock.json
└── attack/                  # Bundled enterprise-attack techniques.json + version.json (`17.1-curated-demo`)

evals/
├── run_eval.py
├── checks/integrity.py
└── golden/                  # incidents/, alerts_preservation.json, origins.json, appendix_a/

infra/README.md              # Docker Lambda Web Adapter + S3/CloudFront + Bedrock access notes
docs/
├── engineering-standards.md
├── architecture/{README.md,data-flow.md,aws-target.md}
└── adr/{0001-dynamodb-on-demand.md,0002-context-pad.md,0003-function-url-vs-api-gateway.md}
```

**Structure Decision**: Split `backend/` + `frontend/` web app with modular Python packages matching Constitution VII boundaries. Evidence MCP runs in-process (same container) for Lambda simplicity while preserving a clean swap seam to a remote SIEM MCP server.

## Architecture (runtime)

**Design pack (CCAR-P):** [docs/architecture/](../../docs/architecture/) — DFDs (time window, SIEM vs Brief) and AWS target (WAF, API Gateway, Bedrock Guardrails, EventBridge/SQS streaming, workers).

### v1 runtime (implemented)

```text
Angular 22 SPA (S3/CloudFront or local ng serve)
  ├── Workspace rail: Focus window (default = full collection, ±60m pad) → Active incident → Enrichment notes
  ├── Chat panel: inline links + View actions + deep-links (phase / technique / host / account)
  ├── 5-tab Evidence stage: Brief (Chronology) · Blast · Provenance · ATT&CK · Gaps + Source legend
  └── Floating CitationDrawer overlay (no layout shift)
    │  HTTPS + Bearer JWT
    ▼
FastAPI on Lambda Function URL / Uvicorn
    │
    ├─ POST /auth/login · POST /auth/logout · GET /auth/me · GET /health
    ├─ POST /investigations/build  {window_start?, window_end?, context_pad_minutes?=60}
    │     Investigation LangGraph (`agents/investigation_graph.py`):
    │     ingest_parse → correlate → enrich_attack → enrich_siem (MCP) → persist (TTL cache)
    ├─ GET  /investigations/state?incident_id=
    ├─ POST /investigations/citations/resolve  → resolved EvidenceEvent or SourceAlert
    └─ POST /chat  → Chat LangGraph (`agents/graph.py`):
          pack → agent ⇄ tools (read-only MCP, max 4 rounds) → verify (+1 retry → agent, else fail-closed 422)
          returns message, verified citations, panel_focus, focus_target, workflow_trace
```

### Production target (same logical seams)

CloudFront + **WAF** → Angular on S3; API via **API Gateway** (+ Cognito) → FastAPI Lambda; **DynamoDB** app DB + investigation cache; messaging **EventBridge → SQS (+ DLQ) → worker**, **SNS** case-ready; MCP queries live SIEM for the window; **Bedrock Guardrails** + app citation verifier. Details: [aws-target.md](../../docs/architecture/aws-target.md).

**LangGraph workflows (implemented):**
1. **Investigation build graph (`agents/investigation_graph.py`)**: `ingest_parse → correlate → enrich_attack → enrich_siem → persist` — deterministic tools at every node (zero LLM calls); emits `workflow_trace` and caches `InvestigationState` (8h TTL).
2. **Chat Q&A graph (`agents/graph.py`)**:
   - `pack` (code) — pack active incident slice + allowed citation index (`agents/context.py`)
   - `agent` ⇄ `tools` (Amazon Bedrock Claude Sonnet `us.anthropic.claude-sonnet-4-6` + read-only MCP tools `search_events`, `get_event`, `list_alerts`, `lookup_attack_technique` via `agents/tools.py`, bounded to `MAX_TOOL_ROUNDS=4`) — multi-hop telemetry inspection and role-aware JSON synthesis (`panel_focus`, `focus_target`)
   - `verify` (code) — fail-closed `verify_assistant_citations` checking structured `citations` AND inline `EVT-*`, `ALT-*`, and mapped `T####(.###)` references in prose; conditional retry edge back to `agent` (`MAX_VERIFY_RETRIES=1`) passing verifier feedback before failing closed with HTTP `422`

Deterministic correlation is **never** performed by an LLM agent.

## Complexity Tracking

| Item | Why Needed | Simpler Alternative Rejected Because |
|------|------------|--------------------------------------|
| Dual LangGraph graphs | Spec/constitution require inspectable multi-step build + Q&A workflows with verify pass and tracing | Single mega-prompt cannot guarantee deterministic correlation, tool audit, or fail-closed citation verification |
| MCP evidence server | Constitution requires MCP boundary + swappable SIEM backend | Direct file reads in narrator bypass tool audit and swap seam |
| Angular + FastAPI split | Constitution stack + maximizable themed master-detail panels and floating citation overlay | Chat-only CLI fails dashboard UX FRs |
| Auto-enrich on gaps | Spec clarify decision | Manual-only enrichment weaker completeness and product story |

## Phase outputs

| Phase | Artifact |
|-------|----------|
| 0 | [research.md](./research.md) |
| 1 | [data-model.md](./data-model.md), [contracts/](./contracts/), [quickstart.md](./quickstart.md) |
| 2 | [tasks.md](./tasks.md) (T001–T069 complete) |
