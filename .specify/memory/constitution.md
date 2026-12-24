<!--
Sync Impact Report
- Version change: 2.0.0 → 2.1.0 (MINOR: Phase 2 chat-answer rules and LangSmith runtime configuration)
- Modified principles: III. Two-Phase Investigation Pipeline; VIII. Observability with LangSmith
- Added: concise question-specific chat answers; regional LANGSMITH_ENDPOINT; tracing stays off
  without a key; /health reports langsmith enabled|disabled
- Removed: none
- Spec + plan + engineering-standards updated in lockstep
- Deferred TODOs: auto-enrichment (Principle XI / spec FR-015) remains specified and is not
  currently wired in the live investigation path
-->

# Sentinel Brief Constitution

Supporting detail: [`docs/engineering-standards.md`](../../docs/engineering-standards.md).  
Plans MUST satisfy this constitution; use the standards doc for implementation guidance.

## Quick Brief

Sentinel Brief is an agentic incident-investigation product for security operations. Given SIEM
events, it produces a **cited** attack timeline, MITRE ATT&CK mapping, and blast-radius
assessment.

**Bar:** outputs are suitable for escalation to leadership and legal review — every claim cites
evidence; an explicit “cannot confirm” is required when evidence is missing.

**Stack:** Python/FastAPI + Angular (authenticated sessions); LangGraph with Claude on Amazon
Bedrock; MCP tool boundaries; LangSmith tracing; golden-dataset evaluation on every meaningful
change; cost-efficient AWS hosting (Lambda Function URL + S3/CloudFront).

**NFR priority:** **Accuracy (trust) → Cost → Latency.**

**Quality:** Production-grade engineering is required. Design for secure, reliable, cost-efficient
web and agent systems per [`docs/engineering-standards.md`](../../docs/engineering-standards.md)
(CCAR-P-aligned practices).

**v1 data:** Primary evidence is the synthetic Meridian Health Partners SIEM export in-repo
(`data/siem_logs.json`). Treat it as regulated healthcare telemetry for handling
rules even though it is synthetic. A later SIEM JSON is a second investigation.

---

## Core Principles

### I. Evidence-Cited Claims (NON-NEGOTIABLE)

- Every factual claim MUST cite `event_id` with source type and timestamp.
- Cited IDs MUST exist in loaded evidence (primary export + enrichment returned for that run).
- ATT&CK mappings MUST include technique ID + name from the loaded catalogue (evidenced or inferred).

### II. Honest Uncertainty Over Fabrication

- Insufficient evidence ⇒ state the gap; never invent facts.
- Findings MUST include confidence (`confirmed` | `likely` | `possible`) and a reason.
- Coverage gaps MUST be first-class output.
- Unconfirmed exfiltration or egress claims MUST carry an explicit gap disclaimer.

### III. Two-Phase Investigation Pipeline

Phase 1 (batch compilation) MUST be an inspectable LangGraph:

`ingest_sanitize → parse_normalize → correlate → blast_gaps → enrich_attack → synthesize_dossier → verify_dossier → persist`

- Ingest MUST strip `note`, keep every pack event, and compute a SHA-256 evidence hash.
- Parse MUST emit an OCSF/ECS `CanonicalEvent` view, keep original `raw_fields` for citation
  drill-down, and sort events by UTC timestamp.
- Correlate MUST build a NetworkX entity graph of actors, hosts, and IPs (`ipaddress` for
  internal vs external classification) and isolate the high-signal attack chain.
- Blast radius and gap checks MUST traverse that graph and compare observed telemetry with
  MITRE data components.
- ATT&CK enrichment MUST start from deterministic Sigma rule matches against the local
  catalogue. A bounded LLM MAY propose additional technique IDs only through a local STIX
  lookup tool. Proposed IDs MUST resolve in the bundled catalogue and MUST NOT remove
  deterministic Sigma mappings.
- Dossier synthesis MAY use an LLM structured-output node to compile timeline, blast radius,
  and gaps with inline `[source | timestamp | EVT-ID]` citations. Event IDs, citation sets,
  phases, and technique IDs MUST remain those produced by deterministic steps.
- The dossier verifier MUST regex-check every `EVT-*` and `T*` ID against the pack and local
  STIX catalogue. Failed verification MAY retry synthesis at most 2 times, then fail closed
  or persist the last verified deterministic dossier.
- The persisted artifact MUST be `investigation_dossier.json` plus an indexed CanonicalEvent
  set. Runtime MUST NOT fetch MITRE or Sigma content per request.

Phase 2 (interactive Q&A) MUST be an inspectable LangGraph:

`hydrate → route → [retrieve if drill-down] → synthesise → verify`

- Hydration MUST load the frozen dossier and CanonicalEvent index into LangGraph memory.
- The intent router MUST classify executive/high-level vs technical drill-down.
- High-level queries SHOULD answer from the frozen dossier without evidence tools.
- Drill-down queries MAY retrieve exact `EVT-*` records and NetworkX graph slices.
- Answers MUST stay bound to the dossier, retrieved events, and declared gaps.
- Chat answers MUST be concise and question-specific. Distinct standard questions MUST
  receive distinct answers. Detailed situation awareness lives in the workspace panels.
- After citation verification, the product MAY compact a verified answer from those same
  cited facts. Compaction MUST NOT add uncited claims or reuse one overview for a different
  question.
- Chat verification MUST check every cited `EVT-*` and `T*` ID before output and fail closed.

Orchestration MUST use LangGraph. Evidence capabilities MUST be exposed through MCP with a
small set of named tools, structured state handoffs, and eval coverage.

### IV. Finding Provenance (NON-NEGOTIABLE)

- Finding `origin` MUST be exactly one of: `source_system` | `investigation` | `both`.
- The original assignment pack has no source alerts; findings from correlated events use
  `investigation` origin.
- Keep distinct incidents separate unless cited evidence links them.

### V. Immutable Evidence and No Label Leakage (NON-NEGOTIABLE)

- Do not modify `data/siem_logs.json`.
- Primary input: `siem_logs.json` (242 events). A later SIEM JSON is a second investigation.
- Strip `note` at ingest; never send to agents, prompts, MCP, answers, or traces.
  Offline use of `note` is limited to authoring/updating the golden dataset.
- Compute counts from data; do not trust stale metadata.

### VI. Evaluation-Gated Quality and Golden Dataset (NON-NEGOTIABLE)

- Versioned golden dataset under `evals/` is the only scored ground truth; runtime MUST NOT read it.
- Full eval (one local command) MUST pass before a meaningful change is considered done.
- No silent golden edits to pass a failing eval; unit-test deterministic code.

### VII. Simplicity, Production Quality, and Modularity

- Clean, production-quality, simple code (YAGNI; typing where it matters).
- Modular, swappable boundaries: LLM, evidence/SIEM backend, ATT&CK, Sigma rules, prompts, auth —
  via interfaces, not SDK lock-in in core correlation logic.
- Extra frameworks or agents MUST be justified in the plan Complexity Tracking section.
- Bound LLM cost: compact context, token and daily caps, cache answers for standard/high-frequency queries.

### VIII. Observability with LangSmith (NON-NEGOTIABLE)

- Trace LangGraph, LLM, tool, and MCP runs (include `user_id`, `role`, `template_id`/`version`).
- NEVER trace `note`, golden contents, secrets, or credentials.
- Tracing MUST stay off unless `LANGSMITH_TRACING` is enabled and `LANGSMITH_API_KEY` is set.
- The LangSmith client MUST send traces to the configured regional `LANGSMITH_ENDPOINT`.
  API keys are region-specific and MUST NOT be assumed valid on the default GCP US host.
- Process startup MUST configure tracing. `GET /health` MUST report `langsmith` as
  `enabled` or `disabled`.

### IX. Guardrails and Fail-Closed Verification (NON-NEGOTIABLE)

- Guard user input, model output, and untrusted tool/MCP/retrieval results.
- Invented or missing citations ⇒ fail closed; failures visible in API/UI and LangSmith.
- Prefer removing unnecessary tools over monitoring tools a role does not need.

### X. Roles and Authentication

- Roles (v1): `soc_analyst` and `ciso` only — versioned prompt templates change narrative only
  (same findings, citations, and origins across roles). Near-term containment questions are
  answered under `soc_analyst`.
- The app MUST support sign-in and sign-out (seeded users for v1, hashed passwords, session or
  JWT); protect APIs; show signed-in user and role; logout clears the session.
- Auth is a swappable module. Out of scope for v1: self-signup, MFA, enterprise SSO, multi-tenant billing.
- Role capability detail: engineering standards.

### XI. Evidence Enrichment Boundary

- When coverage is incomplete, enrichment via MCP against a **SIEM/evidence API** is in scope.
  v1 backs that API with mock SIEM fixtures. How a production SIEM ingests from source systems
  is out of scope for this codebase.
- Empty enrichment ⇒ keep “cannot confirm”; enrichment calls MUST be traced and guarded.
- Until auto-enrichment is wired, coverage gaps MUST still be first-class output and MUST NOT
  be filled by invented evidence.

### XII. Measure Before Claiming Impact

- Claims about analyst time saved or investigation speedup MUST cite measured metrics against
  the documented baseline in the product spec — not anecdotes.

---

## Non-Functional Requirements

1. **Accuracy / trust** (NON-NEGOTIABLE) — golden eval; no invented IDs.  
2. **Cost** — near-zero idle; spend controls; model tiering; no always-on extras unless justified.  
3. **Latency** — hydrated high-level Q&A SHOULD complete in under 2 seconds when the model
   path allows; never skip the verifier for speed.

Numeric targets and operational checklists: engineering standards.

---

## Technology Constraints

- Backend: Python + FastAPI. Frontend: Angular SPA.  
- Agents: LangGraph + Claude on Bedrock (pin model IDs). Observability: LangSmith,
  including the regional `LANGSMITH_ENDPOINT`.  
- Correlation graph: NetworkX. Address classification: `ipaddress`.  
- Canonical schema: OCSF/ECS `CanonicalEvent` field map.  
- ATT&CK: bundled, versioned enterprise catalogue; local STIX lookup; explicit refresh + eval.  
- Detections: local Sigma rules evaluated with pySigma; live path MUST NOT download rules.  
- Hosting: Lambda Function URL (API); S3 + CloudFront for the UI (preferred).  
- Secrets: environment or AWS roles only — never commit secrets.

---

## Definition of Done & Governance

- Delivery follows Spec Kit: specify → clarify → plan → tasks → implement. Plans pass a
  Constitution Check (this file + standards where referenced).
- **Done** = unit tests + full golden eval + dataset integrity + no `note`/golden leakage +
  review of auth, guardrails, verifier, and eval paths.
- Record scope reductions, NFR tradeoffs, and ADRs with the change or in the plan.
- This constitution supersedes conflicting practices; deviations go in plan Complexity Tracking
  with justification.
- Amend via `/speckit-constitution` with a Sync Impact Report; use semantic versioning.

**Version**: 2.1.0 | **Ratified**: 2026-12-10 | **Last Amended**: 2026-12-23
