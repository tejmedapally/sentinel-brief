# Implementation Plan: Incident Investigation Brief

**Branch**: `001-incident-investigation` | **Date**: 2026-12-12 | **Spec**: [spec.md](./spec.md)

**Note**: Filled by `/speckit-plan`. Design artifacts: [research.md](./research.md), [data-model.md](./data-model.md), [contracts/](./contracts/), [quickstart.md](./quickstart.md).

## Summary

Build **Sentinel Brief**: an authenticated Angular + FastAPI product that turns the Meridian Health Partners synthetic SIEM pack into a **cited** multi-incident investigation workspace (chat + five visual panels + **user-selectable time window**, default = full collection range). Deterministic Python correlates events/alerts and maps ATT&CK; LangGraph orchestrates a small agent graph (enrich → narrate → verify) over Claude on Bedrock via MCP evidence tools; LangSmith traces runs; a golden eval harness gates quality. Host API on Lambda Function URL and UI on S3/CloudFront for near-zero idle cost.

## Technical Context

**Language/Version**: Python 3.12+ (backend); TypeScript 5.x / Angular 19+ (frontend)

**Primary Dependencies**: FastAPI, uvicorn/Mangum + AWS Lambda Web Adapter, LangGraph, langchain-aws (Bedrock), MCP SDK / langchain-mcp-adapters, LangSmith, pydantic, passlib/bcrypt or argon2, PyJWT or itsdangerous sessions; Angular (standalone components), Angular Material or lightweight CSS theme tokens

**Storage**: **DynamoDB on-demand** (app users/sessions metadata + `InvestigationState` cache with TTL); **S3** for SPA, evidence packs, ATT&CK bundle; packaged SIEM/enrichment JSON for local/MVP fixtures. No RDS/ElastiCache in MVP.

**Testing**: pytest (+ pytest-asyncio); Angular unit tests (Jest/Vitest or Karma per scaffold); golden eval CLI under `evals/`

**Target Platform**: Local Windows/macOS/Linux for dev; AWS (Lambda + Function URL or HTTP API, DynamoDB, S3, CloudFront, Bedrock, Budgets; prod add WAF, EventBridge, SQS, SNS, Cognito) for deploy

**Project Type**: Web application (SPA + API) with agent/MCP sidecar modules in-process

**Performance Goals**: Warm Q&A p95 ≤ 30s; cold investigation rebuild ≤ 90s; cached Appendix A answers ≤ 3s; never skip verifier

**Constraints**: Accuracy → cost → latency; strip `note`; immutable evidence files; near-zero idle; pin Bedrock model IDs; no always-on ALB/provisioned concurrency unless justified

**Scale/Scope**: ~261 events + alerts; 3 incidents; 2 roles; 10 Appendix A questions; single-tenant demo

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

| Gate | Status | Notes |
|------|--------|-------|
| I Evidence-cited claims | PASS | Verifier node + citation schema in contracts |
| II Honest uncertainty | PASS | Gaps + confidence on findings; auto-enrich may still yield cannot-confirm |
| III Deterministic correlate + LangGraph/MCP | PASS | Correlate/timeline/ATT&CK lookup in Python; MCP for evidence; small agent graph |
| IV Alerts + origin | PASS | Alert passthrough; origin enum; incident picker |
| V Immutable evidence / no note leak | PASS | Integrity check + strip at ingest; traces redact note |
| VI Golden eval | PASS | `evals/` + one command; runtime isolated |
| VII Modular / YAGNI | PASS | Package boundaries below; Complexity Tracking for multi-agent+MCP |
| VIII LangSmith | PASS | Trace all graph/tool/LLM calls with user/role/template |
| IX Guardrails fail-closed | PASS | Citation verify; tool-result injection guards |
| X Auth + 2 roles | PASS | Seeded JWT/session; analyst + ciso templates |
| XI Mock SIEM enrichment | PASS | Auto on gaps + user notice (spec clarify) |
| XII Measure before claim | PASS | Timing hooks in eval/quickstart |
| NFR order accuracy>cost>latency | PASS | Model tiering; cache; no verifier skip |
| CCAR-P / engineering standards | PASS | See research.md + standards doc |

**Post-Phase 1 re-check:** PASS — contracts and data-model encode citations, origins, incidents, enrichment notices, and Appendix A test obligations.

## Project Structure

### Documentation (this feature)

```text
specs/001-incident-investigation/
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/
│   ├── api-openapi.yaml
│   ├── mcp-evidence-tools.md
│   └── investigation-state.schema.json
└── tasks.md                 # /speckit-tasks ✅
```

### Source Code (repository root)

```text
backend/
├── pyproject.toml
├── Dockerfile
├── src/sentinel_brief/
│   ├── api/                 # FastAPI routes, auth deps
│   ├── auth/                # seeded users, JWT/session
│   ├── ingest/              # load SIEM, strip note, integrity
│   ├── correlate/           # timeline, incidents, origins, blast radius
│   ├── attack/              # ATT&CK catalogue load/lookup/refresh
│   ├── mcp_evidence/        # MCP server: search/get/enrich tools
│   ├── agents/              # LangGraph graph, prompts by role
│   ├── guardrails/          # citation verify, input/output guards
│   ├── observability/       # LangSmith helpers
│   └── eval_runner/         # optional thin wrappers; harness may live in evals/
├── tests/
│   ├── unit/
│   ├── integration/
│   └── contract/
└── scripts/
    ├── refresh_attack.py
    └── run_eval.py          # or uv run sentinel-brief-eval

frontend/
├── package.json
├── src/app/
│   ├── core/auth/
│   ├── features/workspace/  # chat + panels + incident picker
│   ├── shared/ui/           # themed panels, maximize
│   └── shared/api/
└── src/styles/              # theme tokens

data/
├── siem_logs.json
├── siem_logs_with_scenarios.json
├── siem_enrichment_mock.json    # to add
└── attack/                      # bundled STIX + version metadata

evals/
├── golden/
└── ...

infra/                           # optional IaC later (SAM/CDK)
docs/
├── engineering-standards.md
└── adr/
```

**Structure Decision**: Split `backend/` + `frontend/` web app with modular Python packages matching constitution VII boundaries. Evidence MCP runs in-process (same container) for Lambda simplicity; interface remains swappable.

## Architecture (runtime)

**Design pack (CCAR-P):** [docs/architecture/](../../docs/architecture/) — updated DFDs (time window, SIEM vs Brief) and AWS target (WAF, API Gateway, Bedrock Guardrails, EventBridge/SQS streaming, workers).

### v1 runtime (implement now)

```text
Angular SPA (S3/CloudFront) ── time-range control (default = full collection window)
    │  HTTPS
    ▼
FastAPI on Lambda (Function URL) ── Auth (JWT)
    │
    ├─ POST /investigations/build|refresh  {window_start?, window_end?, context_pad_minutes?=60}
    │     query = focus ± pad (clamped) → filter events/alerts → label in_context_pad
    │     → ingest → correlate → gap detect → MCP enrich (mock) → ATT&CK map
    │     → cache InvestigationState → notice
    │
    ├─ GET  /investigations/state?incident_id=
    ├─ POST /chat  → LangGraph (narrate + verify) over structured state
    └─ MCP evidence tools (in-process) used by graph + enrich path

Bedrock Claude (Haiku routine / Sonnet synthesis) + LangSmith traces
```

### Production target (same logical seams)

CloudFront + **WAF** → Angular on S3; API via **API Gateway** (+ Cognito) → FastAPI Lambda; **DynamoDB** app DB + investigation cache; messaging **EventBridge → SQS (+ DLQ) → worker**, **SNS** case-ready; MCP queries live SIEM for the window; **Bedrock Guardrails** + app citation verifier. Details: [aws-target.md](../../docs/architecture/aws-target.md).

**LangGraph (minimal agents):**
1. **Context packer** (code) — select active incident slice  
2. **ATT&CK enricher** (LLM optional + catalogue tools) — propose/confirm technique links from structured findings  
3. **Narrator** (LLM + role template) — answer user question  
4. **Verifier** (code) — fail-closed on bad/missing citations; emit enrichment notice fields unchanged  

Deterministic correlation is **not** an LLM agent.

## Complexity Tracking

| Item | Why Needed | Simpler Alternative Rejected Because |
|------|------------|--------------------------------------|
| LangGraph multi-node | Spec/constitution require inspectable agentic workflow + A2A | Single mega-prompt cannot guarantee verify pass or tool boundaries |
| MCP evidence server | Constitution requires MCP demo + swappable SIEM backend | Direct file reads in narrator bypass tool audit and swap seam |
| Angular + FastAPI split | Constitution stack + maximizable themed panels | Chat-only CLI fails dashboard UX FRs |
| Auto-enrich on gaps | Spec clarify decision | Manual-only enrichment weaker completeness and product story |

## Phase outputs

| Phase | Artifact |
|-------|----------|
| 0 | [research.md](./research.md) |
| 1 | [data-model.md](./data-model.md), [contracts/](./contracts/), [quickstart.md](./quickstart.md) |
| 2 | [tasks.md](./tasks.md) via `/speckit-tasks` ✅ |
