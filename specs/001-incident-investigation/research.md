# Research: Incident Investigation Brief

**Date**: 2026-12-23 (initial 2026-12-12, synced post-implementation) | **Feature**: 001-incident-investigation

All Technical Context items resolved against Constitution v2.1.0, engineering standards, clarify session, and post-implementation UX refinements.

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

## Decision: Agent runtime = Dual LangGraph workflows (two-phase investigation + chat)

- **Rationale**: Constitution 2.1.0 requires inspectable Phase 1 compilation and Phase 2 Q&A, LangSmith tracing, and fail-closed verification.
  - `agents/investigation_graph.py`: `ingest_sanitize → parse_normalize → correlate → blast_gaps → enrich_attack → synthesize_dossier → verify_dossier → persist`. Event IDs, citations, phases, and Sigma technique IDs stay deterministic. A bounded LLM may propose extra catalogue IDs through local STIX lookup and may rewrite dossier narrative; the verifier retries synthesis at most twice, then falls back to the deterministic dossier.
  - `agents/graph.py`: `hydrate → route → [retrieve if drill-down] → synthesise → verify`. High-level queries skip tools. Drill-down may call read-only MCP tools. Verifier validates structured `citations` and inline `EVT-*` / mapped `T####(.###)` references. Invented `ALT-*` IDs fail closed. After verification, `brief_answer.py` returns a concise question-specific cited brief.
- **Model pins (resolved)**: `BEDROCK_MODEL_ID_NARRATE=us.anthropic.claude-sonnet-4-6` and `BEDROCK_MODEL_ID_LIGHT=us.anthropic.claude-haiku-4-5-20251001-v1:0` in `config.py` (default region `us-east-1`, US inference profiles).
- **Alternatives considered**: Zero-LLM investigation build (rejected once the two-phase production plan required bounded STIX proposals and cited dossier synthesis); placing the LLM in correlation/blast (rejected — IDs and blast radius stay deterministic); single-pass verifier without self-correction retry (upgraded to bounded retries before fail-closed).

## Decision: MCP in-process evidence server

- **Rationale**: Demonstrate MCP + keep Lambda as one deployable; read-only tools in `mcp_evidence/tools.py`: `search_events`, `get_event`, `lookup_attack_technique`, `get_graph_slice`. Chat LLM binds those tools through `agents/tools.py` with `sanitize_tool_payload`. High-level queries skip those tools. Spec FR-015 still describes `query_siem_enrichment`; that tool is not currently exposed on the live path.
- **Alternatives considered**: External MCP process (ops heavy on Lambda); no MCP (fails constitution).

## Decision: Correlation & executive phase summaries = deterministic Python

- **Rationale**: Constitution III — ingest, CanonicalEvent parse, NetworkX correlation, timeline phase bucketing (`assign_phase`), origin classification, blast radius, gap detection, and Sigma ATT&CK mapping run in deterministic Python. A bounded LLM may only propose extra catalogue-validated IDs and rewrite narrative fields.
- **Executive summaries (post-implementation)**: `TimelineEntry.executive_summary` is generated deterministically in `correlate/timeline.py` from the same cited facts and process-lineage hints (no LLM). CISO compact Brief uses `executive_summary` + deterministic situation lead (surfacing `GAP-INITIAL-ACCESS` fail-closed); SOC analyst view uses dense technical `summary` + inline SIEM fields.
- **Incident split**: Heuristics from host/account/time clusters + alert scenario linkage; golden eval validates separation of `main` vs `SCN-2026-0611-002` vs `SCN-2026-0612-003`.
- **Alternatives considered**: LLM clustering or LLM-rewritten timeline cards (non-reproducible, latency/cost overhead, hallucination risk).

## Decision: ATT&CK = bundled versioned catalogue + refresh script

- **Rationale**: Constitution — local versioned catalogue under `data/attack/` (`techniques.json` + `version.json`, currently `17.1-curated-demo`); refreshable via `backend/scripts/refresh_attack.py`.
- **Prompting**: Never inject full STIX; narrator receives only techniques already mapped onto active incident findings.

## Decision: Enrichment = auto on gaps + user disclosure notice

- **Rationale**: Spec clarify — Option C + transparency. The requirement remains in spec US6 / FR-015.
- **Current status (2026-12-23)**: Live investigation flags coverage gaps and keeps “cannot confirm.” Auto-enrichment and the enrichment notice are not currently wired. `data/siem_enrichment_mock.json` remains the intended fixture for a later wiring.
- **Alternatives considered**: Analyst-only manual button (rejected in clarify).

## Decision: Investigation cache = session build on open/Refresh

- **Rationale**: Spec clarify — Option B; aligns with SC-001 warm timeline.
- **Store**: **DynamoDB on-demand** (`storage.py`, TTL 8h) for both AWS deploy and local dev (via `amazon/dynamodb-local` in `docker-compose.yml`, `DYNAMODB_ENDPOINT_URL=http://localhost:8001`).
- **Messaging (prod)**: EventBridge → SQS jobs → worker; SNS case-ready. v1 runs builds synchronously on `POST /investigations/build`.
- **Rejected**: RDS/ElastiCache (idle cost for demo scale).

## Decision: Time window + context pad (±60 min default)

- **Rationale**: Narrow focus windows miss precursor/follow-on signals; SOC practice uses lookback/lookforward.
- **Behavior**: `query_* = focus ± context_pad_minutes` (default 60), clamped to collection bounds; `in_context_pad: true` on edge evidence; full-collection focus ⇒ pad is a no-op. Date formatting stays AM/PM (`shared/datetime.ts`). The investigation selector and source legend sit in the workspace header.

## Decision: Workspace UX, citation resolution, and chat deep-linking (post-implementation)

- **Five-tab stage**: **Brief** (consolidating attack chronology + situation lead + step-scoped Blast/ATT&CK/Gaps), **Blast**, **Provenance**, **ATT&CK**, and **Gaps**. Removing a separate redundant Timeline tab reduces navigation duplication while preserving the five FR-020 capabilities.
- **Inline master-detail & citation resolver**: Brief chronology, Blast, and ATT&CK resolve each selected item's cited events via `POST /investigations/citations/resolve` and display key SIEM fields inline (no hover-only trapping).
- **Floating citation overlay**: Clicking any event citation chip (in chat or panels) opens a single workspace-level compact floating overlay (`CitationDrawerComponent`) with resolved event fields and a light scrim — avoiding page layout shifts and avoiding jarring tab switches when inspecting a single reference.
- **Chat deep-linking**: `ChatResponse` returns `panel_focus` plus optional `focus_target: { kind: "technique" | "host" | "account", id }`. Scoped chat answers open the target tab and directly select that chronology phase, ATT&CK technique, or Blast host/account; generic overview answers open the tab without forcing a row. Panel-steer answers (`ATT&CK`, `Gaps`, `Blast`) suppress decorative event chips in favor of clickable inline panel links and View buttons.
- **Concise question-specific answers**: Chat stays brief. Timeline walkthrough, initial access, exfiltration, containment, and overview questions produce distinct cited answers. Detail remains in Brief, Blast, ATT&CK, and Gaps.
- **Header layout**: Investigation selector and source legend moved into the header so the evidence table rises. Chat type is one point smaller.

## Decision: Observability = LangSmith

- **Rationale**: Constitution VIII; trace build graph, chat graph, LLM, tool, and MCP runs with `user_id`, `role`, `template_id`/`version`, `incident_id`; redact `note`/golden/secrets (`observability/langsmith.py`).
- **Runtime**: API startup calls `configure_langsmith()`. Tracing stays off without `LANGSMITH_API_KEY`. The client uses `LANGSMITH_ENDPOINT` because keys are region-specific; this workspace uses the AWS US API `https://aws.api.smith.langchain.com`. `GET /health` reports `langsmith: enabled|disabled`.

## Decision: Eval = golden under `evals/` + single CLI

- **Rationale**: FR-012a / FR-017 — `uv run sentinel-brief-eval` scores dataset integrity vs `data/siem_logs.json`, `note` stripping, origins, incident separation, no invented citation IDs, and all 10 Appendix A questions × `soc_analyst` & `ciso`.
