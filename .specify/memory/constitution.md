<!--
Sync Impact Report
- Version change: 1.0.0 → 1.1.0 (MINOR: new principles + material stack/eval expansion)
- Modified principles:
  III. Deterministic Correlation, LLM Synthesis → now requires LangGraph orchestration,
       MCP demo, and agent-to-agent handoffs with inspectable state
  V. Immutable Evidence and No Label Leakage → note may seed golden dataset offline only;
       runtime and golden remain isolated
  VI. Evaluation-Gated Quality → golden dataset is sole scored ground truth; full eval loop
       required after every meaningful change
  VII. Cost-Bounded Simplicity → production-quality/YAGNI language strengthened; Angular UI
       hosting preference called out
- Added principles:
  VIII. Observability with LangSmith (NON-NEGOTIABLE)
  IX. Guardrails and Fail-Closed Verification (NON-NEGOTIABLE)
  X. Role-Conditioned Prompt Templates
- Modified sections:
  Technology and Deployment Constraints → Python/FastAPI + Angular + LangGraph + Bedrock +
    LangSmith; Lambda Function URL API; S3+CloudFront for Angular
  Development Workflow and Quality Gates → one-command eval loop; golden dataset governance
- Removed sections: none
- Templates reviewed: plan/spec/tasks templates read constitution at runtime — no edits here
- Deferred TODOs: none
-->

# Sentinel Brief Constitution

Sentinel Brief is an agentic incident-investigation prototype. It turns SIEM events and
source-system alerts into a cited attack timeline, MITRE ATT&CK mapping, and blast-radius
assessment that a CISO can hand to a board and legal team.

## Core Principles

### I. Evidence-Cited Claims (NON-NEGOTIABLE)

- Every factual claim in any output (timeline entry, finding, blast-radius item, answer,
  executive summary) MUST cite at least one supporting record by `event_id` or `alert_id`,
  together with its source type and timestamp.
- Cited IDs MUST exist in the loaded dataset. A verification pass MUST reject or flag any
  output that cites an unknown ID or states a claim with no citation.
- Every MITRE ATT&CK mapping MUST give the technique ID and name, and the ID MUST exist in the
  loaded ATT&CK catalogue. Mappings MUST be marked as directly evidenced or inferred.

Rationale: in an investigation, an uncited or fabricated conclusion is worse than none; it can
misdirect containment and mislead legal and regulatory reporting.

### II. Honest Uncertainty Over Fabrication

- When the evidence does not support a conclusion, the system MUST say so explicitly
  (for example, "suspicious activity observed, exfiltration cannot be confirmed because the
  relevant logs are absent") rather than fill the gap.
- Each finding MUST carry a confidence level (confirmed, likely, possible) with the reason.
- Coverage gaps MUST be reported as first-class output: missing log sources (such as email),
  missing corroborating records across sources, truncated fields, and unknown data contents.

Rationale: the assignment rewards a correct "cannot confirm" over a confident fabrication, and
analysts must know where the reconstruction is weak.

### III. Deterministic Correlation, LLM Synthesis

- Ingestion, parsing, normalization, cross-source correlation, timeline ordering, and ATT&CK
  catalogue lookup MUST be deterministic code with structured intermediate representations.
- Agent orchestration MUST use LangGraph. Claude on Amazon Bedrock (via langchain-aws) MAY
  propose technique mappings, link events into phases, and write natural-language synthesis,
  but it MUST work only from structured findings and cited events supplied to it, never from
  free recall of the dataset.
- The system MUST demonstrate MCP (expose and/or consume tools via MCP) and agent-to-agent
  communication with a minimal set of named agents, structured messages/state, and a clear job
  for each agent. Agent count MUST stay small; each agent MUST have eval coverage.
- The workflow MUST be visible as discrete steps: ingest → parse → correlate → enrich with
  ATT&CK → synthesise → verify → answer. Each step's intermediate output MUST be inspectable.

Rationale: deterministic steps are reproducible and testable; LangGraph makes multi-agent
handoffs and MCP tool boundaries demable without a custom orchestrator; restricting the model
to supplied evidence shrinks the hallucination surface.

### IV. Source Alert Preservation and Finding Provenance (NON-NEGOTIABLE)

- Source-system alerts MUST be ingested and linked to their supporting events through
  `related_event_ids`.
- Every alert a source system raised MUST appear in the output with its original `alert_id`,
  name, severity, and related events, even when the investigation adds its own findings. The
  system MUST NOT drop, merge away, or rewrite a source alert.
- Every finding MUST carry an `origin` of exactly one of:
  - `source_system` — covered by a source alert and not independently confirmed by the
    investigation;
  - `investigation` — found by the investigation with no covering source alert;
  - `both` — covered by a source alert and independently found by the investigation.
- Distinct incidents (separate actors, accounts, or scenarios) MUST remain separate findings
  and MUST NOT be merged into one attack narrative without cited evidence linking them.

Rationale: analysts need to see what their existing tools already caught versus what this
system adds, and silently losing an existing alert erodes trust immediately.

### V. Immutable Evidence and No Label Leakage (NON-NEGOTIABLE)

- Input datasets are read-only evidence. The system MUST NOT modify
  `data/siem_logs.json` or `data/siem_logs_with_scenarios.json`.
- The primary input is `data/siem_logs_with_scenarios.json`. The original 242 events MUST be
  identical to those in `data/siem_logs.json`, and an automated check MUST verify this.
- The `note` annotation field MUST be stripped at ingest and MUST NOT reach correlation,
  enrichment, prompts, agents, MCP tools, or answers. Offline, `note` MAY be used only to
  author or update the golden dataset. Runtime code MUST NOT read `note` or the golden dataset.
- Dataset metadata MUST NOT be trusted over the data itself (for example, `total_events` is
  stale in the expanded file); counts MUST be computed from the loaded events.

Rationale: an investigation tool that reads the answer key proves nothing, and evidence
integrity is a baseline expectation for any forensic workflow.

### VI. Evaluation-Gated Quality and Golden Dataset (NON-NEGOTIABLE)

- A versioned golden dataset MUST live under `evals/` (or equivalent), separate from SIEM input
  files. It is the only ground truth the evaluation harness may score against.
- The golden dataset MUST capture expected findings, `origin` tags, blast radius (hosts and
  accounts), ATT&CK technique IDs, preserved source alerts, coverage-gap expectations, and
  role-aware expectations for the ten example queries across the three scenarios (June 10 main
  chain; SCN-2026-0611-002; SCN-2026-0612-003).
- Runtime ingest, LangGraph agents, tools, prompts, and MCP MUST NOT read the golden dataset.
- Every meaningful change MUST pass the full evaluation loop before it is considered done. One
  local command MUST run that loop.
- Golden dataset updates require an explicit reason (dataset change or corrected expectation).
  Silent edits solely to make a failing eval pass are forbidden.
- Deterministic components MUST have unit tests. A change that lowers evaluation scores MUST NOT
  be merged without a documented reason.

Rationale: correctness on a noisy dataset has to be measured against a fixed golden set, not
asserted, and the harness is also the demo's evidence that the approach works.

### VII. Cost-Bounded Simplicity and Production Quality

- Code MUST be production-quality, clean, and as simple as possible: clear module boundaries,
  typed where it matters, no dead code, no speculative abstractions.
- Prefer the simplest design that satisfies the principles above (YAGNI). Additional services,
  frameworks, or agents MUST be justified in the plan's Complexity Tracking section.
- LLM usage MUST be bounded: compact structured context instead of raw logs, per-request token
  caps, a daily request cap, and cached answers for the example queries.
- The deployed system MUST have near-zero idle cost and a spend alert configured.

Rationale: this is a prototype that must stay online cheaply and remain demable; complexity and
cost are both liabilities.

### VIII. Observability with LangSmith (NON-NEGOTIABLE)

- LangGraph runs, LLM calls, tool calls, and MCP interactions MUST emit traces reviewable in
  LangSmith, including inputs, intermediate structured state, outputs, and latency/token
  metadata where available.
- Traces MUST record `role`, `template_id`, and `template_version` when role-conditioned
  prompts are used.
- Traces MUST NOT include the stripped `note` field, golden-dataset contents, secrets, or AWS
  credentials.

Rationale: LangSmith is how we debug agent behaviour, demonstrate trustworthiness in the
interview, and verify that guardrails and role templates actually fired.

### IX. Guardrails and Fail-Closed Verification (NON-NEGOTIABLE)

- Input and output guardrails MUST run on user queries and model outputs (including
  prompt-injection resistance and refusal of unsafe operations outside investigation scope).
- Citation verification is mandatory: answers that invent `event_id` or `alert_id` values, or
  that make factual claims without citations, MUST fail closed.
- Guardrail failures MUST be visible in the API and UI and MUST appear in LangSmith traces.

Rationale: fabricated identifiers are especially dangerous in incident response; fail-closed
behaviour protects the board/legal consumer of the output.

### X. Role-Conditioned Prompt Templates

- The API and UI MUST accept a user role. Minimum supported roles: `soc_analyst`,
  `incident_responder`, and `ciso`.
- Prompt templates MUST be selected by role. Templates are versioned; `template_id` and
  `template_version` MUST be logged in LangSmith.
- Role changes presentation and emphasis only. Findings, citations, alert preservation, and
  `origin` tagging MUST be identical across roles for the same investigation state.
- Role-specific outputs remain subject to citation and guardrail checks. The golden dataset
  MUST include role-aware expectations for key queries (detailed cited timeline for analyst;
  containment focus for responder; board summary for CISO).

Rationale: a CISO and a SOC analyst need different narrative density from the same evidence;
separate investigation pipelines per role would diverge and are forbidden.

## Technology and Deployment Constraints

- Backend: Python with FastAPI.
- Frontend: Angular SPA with a chat panel and a cited timeline view.
- Agent runtime: LangGraph with Claude on Amazon Bedrock via langchain-aws. Prefer a cheaper
  model for routine steps and a stronger model for final cited synthesis.
- Observability: LangSmith for agent/LLM/tool/MCP traces.
- ATT&CK knowledge: the public MITRE ATT&CK enterprise STIX catalogue, cached locally or
  bundled, with the catalogue version recorded in outputs.
- Hosting (cheap, always available):
  - API: AWS Lambda behind a Lambda Function URL, packaged as a container image with the
    Lambda Web Adapter.
  - UI: Angular static assets on S3 + CloudFront (preferred for near-zero idle cost). Serving
    the Angular build from FastAPI is allowed only if justified for demo simplicity.
  - No always-on billed resources (no load balancers, no provisioned concurrency) unless
    explicitly justified in the plan.
- Cost and abuse guardrails: AWS Budgets alert, reserved concurrency cap on the function, and
  a shared access code on the app.
- The dataset is synthetic, but the system MUST be designed as if it held regulated healthcare
  data: no secrets in source control, and least-privilege IAM.

## Development Workflow and Quality Gates

- Work follows the Spec Kit flow: specify → clarify → plan → tasks → implement. Each plan MUST
  pass a Constitution Check against these principles before implementation.
- Before a change is considered done: unit tests pass, the full golden-dataset evaluation loop
  passes, the dataset integrity check passes, and no output or trace path can include the
  `note` field or golden-dataset contents.
- Every scope reduction MUST be written down with what was excluded and why, for use in the
  interview walkthrough.
- Secrets, LangSmith API keys, and AWS credentials MUST come from the environment or
  AWS-managed roles, never from committed files.

## Governance

- This constitution supersedes other project practices. Plans, tasks, and reviews MUST verify
  compliance, and any deviation MUST be recorded with its justification in the plan's
  Complexity Tracking section.
- Amendments are made through `/speckit-constitution`, recorded with a Sync Impact Report, and
  versioned semantically: MAJOR for removing or redefining a principle, MINOR for adding a
  principle or materially expanding guidance, PATCH for clarifications.
- Compliance is reviewed at each plan's Constitution Check and before each deployment.

**Version**: 1.1.0 | **Ratified**: 2026-12-10 | **Last Amended**: 2026-12-10
