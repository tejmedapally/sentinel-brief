<!--
Sync Impact Report
- Version change: 1.5.1 → 1.5.2 (PATCH: roles reduced to soc_analyst + ciso per assignment)
- Removed: incident_responder role (containment questions answered under soc_analyst)
- Spec + engineering-standards updated in lockstep
- Deferred TODOs: none
-->

# Sentinel Brief Constitution

Supporting detail: [`docs/engineering-standards.md`](../../docs/engineering-standards.md).  
Plans MUST satisfy this constitution; use the standards doc for implementation guidance.

## Quick Brief

Sentinel Brief is an agentic incident-investigation product for security operations. Given SIEM
events and source-system alerts, it produces a **cited** attack timeline, MITRE ATT&CK mapping,
and blast-radius assessment.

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
(`data/siem_logs_with_scenarios.json`). Treat it as regulated healthcare telemetry for handling
rules even though it is synthetic.

---

## Core Principles

### I. Evidence-Cited Claims (NON-NEGOTIABLE)

- Every factual claim MUST cite `event_id` or `alert_id` with source type and timestamp.
- Cited IDs MUST exist in loaded evidence (primary export + enrichment returned for that run).
- ATT&CK mappings MUST include technique ID + name from the loaded catalogue (evidenced or inferred).

### II. Honest Uncertainty Over Fabrication

- Insufficient evidence ⇒ state the gap; never invent facts.
- Findings MUST include confidence (`confirmed` | `likely` | `possible`) and a reason.
- Coverage gaps MUST be first-class output.

### III. Deterministic Correlation, LLM Synthesis

- Ingest/parse/correlate/timeline/ATT&CK lookup MUST be deterministic code.
- Orchestration MUST use LangGraph; Claude on Bedrock may synthesize only from supplied
  structured findings and citations.
- Evidence and related capabilities MUST be exposed through MCP (and/or consumed via MCP) with
  a small set of named agents, structured state handoffs, and eval coverage per agent.
- Pipeline MUST be inspectable: ingest → parse → correlate → ATT&CK enrich → synthesise →
  verify → answer.

### IV. Source Alert Preservation and Finding Provenance (NON-NEGOTIABLE)

- Preserve every source alert (`alert_id`, name, severity, `related_event_ids`); never drop or rewrite.
- Finding `origin` MUST be exactly one of: `source_system` | `investigation` | `both`.
- Keep distinct incidents separate unless cited evidence links them.

### V. Immutable Evidence and No Label Leakage (NON-NEGOTIABLE)

- Do not modify `data/siem_logs.json` or `data/siem_logs_with_scenarios.json`.
- Primary input: `siem_logs_with_scenarios.json`; original 242 events MUST match `siem_logs.json`.
- Strip `note` at ingest; never send to agents, prompts, MCP, answers, or traces.
  Offline use of `note` is limited to authoring/updating the golden dataset.
- Compute counts from data; do not trust stale metadata.

### VI. Evaluation-Gated Quality and Golden Dataset (NON-NEGOTIABLE)

- Versioned golden dataset under `evals/` is the only scored ground truth; runtime MUST NOT read it.
- Full eval (one local command) MUST pass before a meaningful change is considered done.
- No silent golden edits to pass a failing eval; unit-test deterministic code.

### VII. Simplicity, Production Quality, and Modularity

- Clean, production-quality, simple code (YAGNI; typing where it matters).
- Modular, swappable boundaries: LLM, evidence/SIEM backend, ATT&CK, prompts, auth — via
  interfaces, not SDK lock-in in core correlation logic.
- Extra frameworks or agents MUST be justified in the plan Complexity Tracking section.
- Bound LLM cost: compact context, token and daily caps, cache answers for standard/high-frequency queries.

### VIII. Observability with LangSmith (NON-NEGOTIABLE)

- Trace LangGraph, LLM, tool, and MCP runs (include `user_id`, `role`, `template_id`/`version`).
- NEVER trace `note`, golden contents, secrets, or credentials.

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

### XII. Measure Before Claiming Impact

- Claims about analyst time saved or investigation speedup MUST cite measured metrics against
  the documented baseline in the product spec — not anecdotes.

---

## Non-Functional Requirements

1. **Accuracy / trust** (NON-NEGOTIABLE) — golden eval; no invented IDs.  
2. **Cost** — near-zero idle; spend controls; model tiering; no always-on extras unless justified.  
3. **Latency** — suitable for interactive analyst workflows; never skip the verifier for speed.

Numeric targets and operational checklists: engineering standards.

---

## Technology Constraints

- Backend: Python + FastAPI. Frontend: Angular SPA.  
- Agents: LangGraph + Claude on Bedrock (pin model IDs). Observability: LangSmith.  
- ATT&CK: bundled, versioned enterprise STIX; explicit refresh process + eval.  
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

**Version**: 1.5.2 | **Ratified**: 2026-12-10 | **Last Amended**: 2026-12-12
