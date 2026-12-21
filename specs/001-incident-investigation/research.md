# Research: Incident Investigation Brief

**Date**: 2026-12-16 (initial 2026-12-12, synced post-implementation) | **Feature**: 001-incident-investigation

All Technical Context items resolved against Constitution v1.5.2, engineering standards, clarify session, and post-implementation UX refinements.

## Decision: Backend = FastAPI on Lambda Function URL (v1); API Gateway + WAF (prod target)

- **Rationale**: Constitution mandates Python/FastAPI and cheap always-on hosting; Function URL + AWS Lambda Web Adapter (`backend/Dockerfile`) avoids ALB idle cost and gives longer timeout headroom vs API Gateway defaults. `sentinel_brief/lambda_handler.py` (Mangum) is also provided for API Gateway deployments.
- **Production target (CCAR-P)**: CloudFront + **AWS WAF** → **API Gateway HTTP API** (APIM) → same FastAPI Lambda; Cognito for AuthN; EventBridge/SQS worker for alert/schedule builds; Bedrock Guardrails + app verifier. Documented in `docs/architecture/aws-target.md`.
- **Alternatives considered**: App Runner (closed to new customers); ECS Express Mode (ALB cost); always-on EC2/Lightsail (higher idle $); API Gateway on day-one of v1.

## Decision: Frontend = Angular 22.3 SPA on S3 + CloudFront

- **Rationale**: Constitution stack; standalone components + Angular signals; custom CSS theme tokens (`frontend/src/styles/theme.css`) with per-source colors (`endpoint`, `auth`, `network`, `cloud_storage`) and themed scrollbars keep the bundle lean and visually cohesive without Angular Material overhead. Tests use Vitest (`npm test`).
- **Alternatives considered**: Serve Angular from Lambda (larger cold package); Angular Material (heavier default chrome); React (not chosen in constitution).

## Decision: Auth = seeded users + JWT (Bearer)

- **Rationale**: Spec requires real login/logout; JWT (`PyJWT`, HS256) works well with SPA + Lambda (stateless). Passwords hashed with Argon2 (`passlib[argon2]`), plus logout token denylist via `SessionRepository`.
- **Alternatives considered**: Server-side cookie sessions (harder CORS/CSRF on Function URL); Cognito (swappable later via auth module boundary).

## Decision: Agent runtime = Dual LangGraph workflows (deterministic Build + cyclic Bedrock ReAct Chat)

- **Rationale**: Constitution requires inspectable build + chat pipelines, LangSmith tracing, and fail-closed verification.
  - `agents/investigation_graph.py`: purely deterministic `ingest_parse → correlate → enrich_attack → enrich_siem → persist` (sub-second rebuilds, zero token waste, cryptographic `evidence_hash` reproducibility, zero timeline/blast hallucination).
  - `agents/graph.py`: cyclic ReAct graph `pack → agent ⇄ tools (max 4 rounds) → verify (+1 self-correction retry → agent, else fail-closed HTTP 422)`. Verifier validates both structured `citations` and inline `EVT-*`, `ALT-*`, and mapped `T####(.###)` references in assistant prose.
- **Model pins (resolved)**: `BEDROCK_MODEL_ID_NARRATE=us.anthropic.claude-sonnet-4-6` and `BEDROCK_MODEL_ID_LIGHT=us.anthropic.claude-haiku-4-5-20251001-v1:0` in `config.py` (default region `us-east-1`, US inference profiles).
- **Alternatives considered**: Placing LLMs in Build Steps 3–4 (rejected — hurts latency, determinism, and blast/timeline trust on window changes); pre-routed keyword retrieval / offline rule-based chat narrator (removed — unnecessary complexity now that live Bedrock ReAct tool calling is active); single-pass verifier without self-correction retry (upgraded to 1 bounded retry before fail-closed `422`).

## Decision: MCP in-process evidence server

- **Rationale**: Demonstrate MCP + keep Lambda as one deployable; read-only tools in `mcp_evidence/tools.py`: `search_events`, `get_event`, `list_alerts`, `lookup_attack_technique`, plus `query_siem_enrichment` for gap auto-enrichment. Chat LLM binds the four read-only tools through `agents/tools.py` with `sanitize_tool_payload`.
- **Alternatives considered**: External MCP process (ops heavy on Lambda); no MCP (fails constitution).

## Decision: Correlation & executive phase summaries = deterministic Python

- **Rationale**: Constitution III — ingest, incident split, timeline phase bucketing (`assign_phase`), origin classification, blast radius, gap detection, and ATT&CK mapping run in deterministic Python without LLM calls.
- **Executive summaries (post-implementation)**: `TimelineEntry.executive_summary` is generated deterministically in `correlate/timeline.py` from the same cited facts and process-lineage hints (no LLM). CISO compact Brief uses `executive_summary` + deterministic situation lead (surfacing `GAP-NO-EMAIL` fail-closed); SOC analyst view uses dense technical `summary` + inline SIEM fields.
- **Incident split**: Heuristics from host/account/time clusters + alert scenario linkage; golden eval validates separation of `main` vs `SCN-2026-0611-002` vs `SCN-2026-0612-003`.
- **Alternatives considered**: LLM clustering or LLM-rewritten timeline cards (non-reproducible, latency/cost overhead, hallucination risk).

## Decision: ATT&CK = bundled versioned catalogue + refresh script

- **Rationale**: Constitution — local versioned catalogue under `data/attack/` (`techniques.json` + `version.json`, currently `17.1-curated-demo`); refreshable via `backend/scripts/refresh_attack.py`.
- **Prompting**: Never inject full STIX; narrator receives only techniques already mapped onto active incident findings.

## Decision: Enrichment = auto on gaps + user disclosure notice

- **Rationale**: Spec clarify — Option C + transparency.
- **Fixture (resolved)**: `data/siem_enrichment_mock.json` provides both a **hit** case (`GAP-EXFIL-EGRESS`) and an **empty** case (`GAP-NO-EMAIL`) so evaluation and demos prove both enrichment incorporation and fail-closed non-confirmation. The UI surfaces deduped enrichment notes in a rail disclosure control.
- **Alternatives considered**: Analyst-only manual button (rejected in clarify).

## Decision: Investigation cache = session build on open/Refresh

- **Rationale**: Spec clarify — Option B; aligns with SC-001 warm timeline.
- **Store**: **DynamoDB on-demand** (`storage.py`, TTL 8h) for both AWS deploy and local dev (via `amazon/dynamodb-local` in `docker-compose.yml`, `DYNAMODB_ENDPOINT_URL=http://localhost:8001`).
- **Messaging (prod)**: EventBridge → SQS jobs → worker; SNS case-ready. v1 runs builds synchronously on `POST /investigations/build`.
- **Rejected**: RDS/ElastiCache (idle cost for demo scale).

## Decision: Time window + context pad (±60 min default)

- **Rationale**: Narrow focus windows miss precursor/follow-on signals; SOC practice uses lookback/lookforward.
- **Behavior**: `query_* = focus ± context_pad_minutes` (default 60), clamped to collection bounds; `in_context_pad: true` on edge evidence; full-collection focus ⇒ pad is a no-op. Workspace rail places **Focus** before **Active incident** with consistent AM/PM date formatting (`shared/datetime.ts`).

## Decision: Workspace UX, citation resolution, and chat deep-linking (post-implementation)

- **Five-tab stage**: **Brief** (consolidating attack chronology + situation lead + step-scoped Blast/ATT&CK/Gaps), **Blast**, **Provenance**, **ATT&CK**, and **Gaps**. Removing a separate redundant Timeline tab reduces navigation duplication while preserving the five FR-020 capabilities.
- **Inline master-detail & citation resolver**: Brief chronology, Blast, and ATT&CK resolve each selected item's cited events via `POST /investigations/citations/resolve` and display key SIEM fields inline (no hover-only trapping).
- **Floating citation overlay**: Clicking any event/alert citation chip (in chat or panels) opens a single workspace-level compact floating overlay (`CitationDrawerComponent`) with resolved event/alert fields and a light scrim — avoiding page layout shifts and avoiding jarring tab switches when inspecting a single reference.
- **Chat deep-linking**: `ChatResponse` returns `panel_focus` plus optional `focus_target: { kind: "technique" | "host" | "account", id }`. Scoped chat answers open the target tab and directly select that chronology phase, ATT&CK technique, or Blast host/account; generic overview answers open the tab without forcing a row. Panel-steer answers (`ATT&CK`, `Gaps`, `Blast`) suppress decorative event chips in favor of clickable inline panel links and View buttons.

## Decision: Observability = LangSmith

- **Rationale**: Constitution VIII; trace build graph, chat graph, and MCP enrichment with `user_id`, `role`, `template_id`/`version`, `incident_id`; redact `note`/golden/secrets (`observability/langsmith.py`).

## Decision: Eval = golden under `evals/` + single CLI

- **Rationale**: FR-012a / FR-017 — `uv run sentinel-brief-eval` scores dataset integrity vs `data/siem_logs.json`, `note` stripping, alert preservation, origins, incident separation, no invented citation IDs, and all 10 Appendix A questions × `soc_analyst` & `ciso`.
