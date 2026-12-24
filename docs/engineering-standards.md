# Sentinel Brief Engineering Standards

Implementation and operational guidance referenced by `.specify/memory/constitution.md`.
Keep the constitution short; put depth here.

## Roles (capabilities after login)

v1 supports **two** roles, matching the product brief (SOC analyst and CISO).

| Role | Who | Capabilities | Default answer style |
|---|---|---|---|
| `soc_analyst` | Tier 1–2 SOC | Sign in/out; cited Q&A; full timeline, findings, ATT&CK, gaps; inspect citations; sees auto-enrichment notices; answers near-term containment / IR-style questions | Detailed timeline, technique IDs, evidence chains; operational next steps when asked |
| `ciso` | Security executive | Sign in/out; same underlying investigation; executive summary views; blast radius, confidence, and gaps; sees auto-enrichment notices | Concise leadership language, residual risk, citations retained |

**Auth (v1):** Seeded accounts (at least one per role), password hashing, session or JWT, logout, protected APIs.  
**Out of scope (v1):** Self-registration, password-reset email, MFA, enterprise SSO, multi-tenant billing.  
**Not in v1:** A separate `incident_responder` role — containment questions are handled by `soc_analyst`.

## NFR targets and rationale

**Priority:** Accuracy (trust) → Cost → Latency.

**Rationale:** Investigation outputs can drive containment and leadership decisions; incorrect
claims are worse than slower answers. Manual correlation for comparable work is measured in
hours, so interactive responses in seconds to low tens of seconds are adequate. Hosting must
remain cost-efficient; Lambda cold start is an accepted tradeoff and SHOULD be visible to the
user when it occurs. A future mode MAY tighten latency for operational analyst workflows
without weakening citation or golden-eval gates.

| Area | Target |
|---|---|
| Accuracy | Golden eval pass (reconstruction, origins, citations); zero invented IDs; ATT&CK IDs resolve in the pinned catalogue |
| Cost | Near-zero idle (no ALB / provisioned concurrency unless justified); AWS Budgets alert; reserved concurrency; smaller/cheaper model for routine steps, stronger model for final cited synthesis; ATT&CK bundled locally; prompt caching only for small stable prefixes |
| Latency | Hydrated high-level Q&A target < 2s when the model path allows; warm Q&A p95 ≤ 30s; cold investigation rebuild ≤ 90s; cached standard queries ≤ 3s; never skip the verifier to hit latency targets |
| Effectiveness metrics | Measure time-to-first-cited-timeline and time to complete the standard query set vs the product baseline (6–8 hours manual correlation); do not publish unmeasured savings |

## Evidence and enrichment

- System of record: SIEM/evidence plane (primary export + optional enrichment API).
- On a coverage gap during build/refresh: system auto-calls MCP `query_siem` (or equivalent) →
  re-correlate using only returned event IDs; empty result keeps “cannot confirm.” User MUST be
  informed that the agent did extra work to pull missing details and finalize the investigation.
- v1 enrichment backend: mock SIEM fixtures. Production SIEM collection from endpoint, identity,
  network, email, and cloud control planes is outside this repository.

## Architecture pack

Logical DFDs and the AWS target reference (WAF, API Gateway, Bedrock Guardrails, streaming,
workers) live under [`docs/architecture/`](./architecture/). Keep implementation plans linked
there; do not duplicate full diagrams in the constitution.

## Production agent and platform practices

Aligned with CCAR-P (Claude Certified Architect – Professional) competencies for production
Claude/agent systems.

### Solution design

- Keep deterministic work (ingest, parse, NetworkX correlate, Sigma match, verify, catalogue
  lookup) separate from model work (bounded STIX-assisted ATT&CK proposals, dossier narrative,
  chat answers).
- Use a small orchestrator plus named subagents; grant each agent only the tools it needs.
- Record material tradeoffs as ADRs (`docs/adr/` or the feature plan).
- Keep deployment (Lambda + LangGraph + Bedrock) consistent with data-handling and cost constraints.

### Models, prompting, and context

- Tier models deliberately; pin model IDs used in evaluation and release; re-baseline evals on upgrade.
- Build context progressively from structured findings and citations — not raw log dumps or the
  full ATT&CK STIX document in-prompt.
- Place stable prompt content before dynamic content; cache only small stable prefixes when it
  improves cost and latency without harming accuracy.
- Version prompt templates; never silently change golden expectations to match a weak prompt.

### Integration

- Enforce AuthN and AuthZ on APIs and on tool access by role; use least-privilege IAM.
- MCP/tools: typed contracts, timeouts, least-privilege tool lists; remove unused tools rather
  than leaving them and monitoring misuse.
- Retries with backoff; side-effecting tools idempotent or safely deduplicated; define fallback
  when Bedrock or MCP is unavailable (cached response, structured findings without narrative, or
  a clear error — never uncited invention).
- Instrument LangSmith (and basic app metrics) for latency, tokens, tool errors, guardrail hits,
  and cache hits. Configure `LANGSMITH_ENDPOINT` for the org’s region; tracing stays off without
  an API key. Never trace `note`, golden contents, secrets, or credentials.

### Evaluation

- Golden-dataset evaluation is the primary quality gate, derived from investigation outcomes.
- Prefer deterministic checks for citations, IDs, and origins. An LLM-as-judge, if used, MUST
  NOT be the sole release gate and MUST be checked for known biases.
- Optimize cost and latency only after accuracy gates pass.
- Diagnose regressions from traces and logs before increasing model size.
- Role-aware golden cases cover `soc_analyst` and `ciso` only (including analyst containment questions).

### Governance and safety

- Rank risks and prefer stronger controls (remove capability > gate > detect).
- Fail closed or escalate on low confidence or verification failure, especially for executive-
  facing summaries.
- Handle evidence as regulated data: residency-aware Bedrock use, no secrets in git, redact
  credentials in logs/traces, retain audit-friendly run metadata, isolate sessions across users.
- Document operational limits (cold start, mock enrichment) in the runbook.
- Operators need: how to sign in per role, how to read traces, how to run eval, how to refresh
  ATT&CK, and which backends are mocked vs live.
- AI-assisted implementation is allowed; humans remain accountable for auth, guardrails,
  citation verification, and evaluation code.

## Modular package boundaries

**Packages:** ingest/normalize, correlate/timeline, ATT&CK catalogue, MCP/evidence tools,
LangGraph agents, guardrails/verifier, eval/golden harness, API, UI, auth.

**Swappable providers:** LLM provider/model, evidence backend (fixture SIEM vs live SIEM API),
ATT&CK catalogue source/version, prompt templates, auth adapter.
