# Research: Incident Investigation Brief

**Date**: 2026-12-12 | **Feature**: 001-incident-investigation

All Technical Context items resolved against constitution v1.5.2, engineering standards, and clarify session.

## Decision: Backend = FastAPI on Lambda Function URL (v1); API Gateway + WAF (prod target)

- **Rationale**: Constitution mandates Python/FastAPI and cheap always-on hosting; Function URL avoids ALB idle cost and long-timeout friendliness vs API Gateway defaults for the take-home.
- **Production target (CCAR-P)**: CloudFront + **AWS WAF** → **API Gateway HTTP API** (APIM) → same FastAPI Lambda; Cognito for AuthN; EventBridge/SQS worker for alert/schedule builds; Bedrock Guardrails + app verifier. Documented in `docs/architecture/aws-target.md`.
- **Alternatives considered**: App Runner (closed to new customers); ECS Express Mode (ALB cost); always-on EC2/Lightsail (higher idle $); API Gateway on day-one of v1 (adds idle baseline without demo value).

## Decision: Frontend = Angular SPA on S3 + CloudFront

- **Rationale**: Constitution stack; static hosting is near-zero idle; maximizable themed panels fit SPA layout.
- **Alternatives considered**: Serve Angular from Lambda (simpler URL, larger cold package); React (not chosen in constitution).

## Decision: Auth = seeded users + JWT (Bearer)

- **Rationale**: Spec requires real login/logout; JWT works well with SPA + Lambda (stateless). Passwords hashed (argon2/bcrypt).
- **Alternatives considered**: Server-side cookie sessions (fine, slightly harder CORS/CSRF on Function URL); Cognito (swappable later, more cost/setup for v1).

## Decision: Agent runtime = LangGraph + Bedrock (langchain-aws)

- **Rationale**: Constitution; LangSmith-first tracing; multi-node verify path.
- **Model tiering**: Haiku (or pinned cheap model) for light classification if needed; Sonnet (or pinned stronger) for final cited narration. Pin IDs in config/env.
- **Alternatives considered**: PydanticAI (weaker LangSmith/multi-agent story); single Claude Messages loop (harder verify/tool audit).

## Decision: MCP in-process evidence server

- **Rationale**: Demonstrate MCP + keep Lambda as one deployable; tools: `search_events`, `get_event`, `list_alerts`, `query_siem_enrichment`.
- **Alternatives considered**: External MCP process (ops heavy on Lambda); no MCP (fails constitution).

## Decision: Correlation = deterministic Python packages

- **Rationale**: Constitution III — ingest/correlate/timeline/origin/incident split without LLM.
- **Incident split**: Heuristics from host/account/time clusters + alert scenario linkage; golden eval validates separation of main vs SCN-0611 vs SCN-0612.
- **Alternatives considered**: LLM clustering (non-reproducible, citation risk).

## Decision: ATT&CK = bundled STIX + refresh script

- **Rationale**: Constitution — versioned local catalogue; no per-request MITRE download; refresh command + eval.
- **Prompting**: Never inject full STIX; narrator gets only techniques already on findings (optional small prompt-cache prefix for role policy).

## Decision: Enrichment = auto on gaps + user notice

- **Rationale**: Spec clarify — Option C + transparency.
- **Fixture**: `data/siem_enrichment_mock.json` keyed by gap type / host / window; empty allowed.
- **Alternatives considered**: Analyst-only button (rejected in clarify).

## Decision: Investigation cache = session build on open/Refresh

- **Rationale**: Spec clarify — Option B; aligns with SC-001 warm timeline.
- **Store (MVP + prod):** **DynamoDB on-demand** for app metadata and `InvestigationState` (TTL as cache expiry); keyed by user/session + evidence hash + window. Refresh / new window overwrites. Optional warm Lambda memory is not the source of truth.
- **Messaging (prod):** EventBridge (alerts/schedule) → SQS jobs → worker; SNS case-ready. MVP may run builds only on the API Lambda until queues are enabled.
- **Rejected:** In-memory-only (lost on cold start); RDS/ElastiCache (idle cost for demo scale).
- **Local/dev:** Same repository interface; DynamoDB Local or in-memory fake behind the port.

## Decision: Time window + context pad (±60 min default)

- **Rationale**: Narrow focus windows miss precursor/follow-on signals; SOC practice uses lookback/lookforward. Pad keeps correlation honest without silently lying about the user’s selected focus.
- **Behavior:** `query_* = focus ± context_pad_minutes` (default 60), clamped to collection bounds; label `in_context_pad` on edge evidence; full-collection focus ⇒ pad is a no-op.
- **Alternatives considered:** Exact focus only (simpler, higher miss risk); silent expand without labels (breaks analyst trust).

## Decision: Observability = LangSmith

- **Rationale**: Constitution VIII; include user_id, role, template_id/version, incident_id; never note/golden/secrets.

## Decision: Eval = golden under evals/ + one CLI

- **Rationale**: FR-012a / FR-017 — all Appendix A × 2 roles; alert preservation; origins; no invented IDs; dataset integrity vs `siem_logs.json`.

## Decision: UI panels

- Fixed five panels + incident picker; maximize fills dashboard region (chat visible). Theme via CSS variables / Angular Material theme tokens — pick one library in tasks, keep density role-aware.

## Open items deferred to tasks (not blocking plan)

- Exact Bedrock model ID strings per account/region  
- Angular major version pin at scaffold time  
- Whether enrichment mock returns data for exfil gap in demo path (design both empty and hit fixtures for eval)
