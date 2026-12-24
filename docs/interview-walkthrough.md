# Sentinel Brief: interview walkthrough and discussion notes

Covers deliverables 2 (5–10 minute walkthrough) and 3 (trust, agentic design, product thinking) of the Cyber Incident Investigation Intelligence assignment.

## Before the demo (5 minutes)

1. Start Docker Desktop, then `docker compose up -d` (DynamoDB Local on 8001). The API and eval fail without it.
2. `cd backend; uv run uvicorn sentinel_brief.api.main:app --reload --port 8000`
3. `cd frontend; npm start` → <http://localhost:4200>
4. Log in as `analyst` / `analyst123`; if the timeline lacks a **Privilege escalation** phase, rebuild (cache is keyed on the pack hash, not on rule changes).
5. Keep a second browser profile logged in as `ciso` / `ciso123`.

## Walkthrough script (about 9 minutes)

### 0:00–1:00 What I built

- A cited investigation workspace for the Meridian Health Partners SIEM pack: 242 events across endpoint, auth, network, and cloud storage.
- It turns the pack into one frozen, cited `InvestigationState` (timeline, ATT&CK findings, blast radius, gaps) and lets an analyst or CISO question it in chat.
- Every claim on screen resolves to an event ID, its source type, and its timestamp. If the system cannot cite it, it does not say it.

### 1:00–4:00 Live demo

1. **Attack Brief**: nine ATT&CK phases plus one unmapped logoff, from 08:12 to 20:08 UTC on Jun 10, 2026. Click a cite chip to open the raw event (EVT-0221: `WINWORD.EXE → cmd.exe` running hidden, encoded PowerShell).
2. Point out **Privilege escalation**: EVT-0233, `cmd.exe` at SYSTEM integrity spawned by `PSEXESVC.exe` on FILE-SRV-02 (T1543.003). Integrity rises from medium on WKSTN-07, to high on AUTH-SRV-01, to SYSTEM on FILE-SRV-02.
3. **Blast**: 3 hosts in the order the attacker reached them, 1 account (jdavis), plus external IP 185.220.101.45 and bucket `ext-drop-xf9q2`.
4. **Gaps**: four evidence-backed gaps. Each one names the events or missing telemetry behind it; none are generic.
5. **Chat (analyst)**: ask Q1 (timeline), Q6 (exfiltration: names `\\FILE-SRV-02\finance-data\2026\*`, the 2.47 GB archive, the bucket, and the cleanup), and Q10 (seven containment steps, each with a citation).
6. **Chat (CISO)**: ask Q9 (three sentences for a board audience, with the uncertainty stated).

### 4:00–6:00 Architecture decisions

- **Two LangGraph graphs.**
  - Build graph: ingest/sanitize → parse/normalize → correlate → blast and gaps → ATT&CK enrichment → synthesize → verify → persist.
  - Chat graph: hydrate → route → agent ⇄ MCP tools → verify.
  - The expensive, deterministic work happens once per pack; chat reads the frozen result.
- **Deterministic correlation, LLM narration.**
  - Phase and technique mapping uses rules in `data/detections/patterns.json`. Each rule records its source: Sigma, Elastic, LOLBAS, or MITRE.
  - Technique names come from a bundled ATT&CK catalogue, with no live MITRE calls.
  - Reproducible: the same pack always gives the same core timeline.
- **Read-only MCP evidence tools** for the chat agent: `search_events`, `get_event`, `lookup_attack_technique`, `get_graph_slice`. The model can look things up; it cannot change state.
- **Fail-closed verify node.**
  - It rejects any event ID, alert ID, or ATT&CK ID that is not part of the active incident.
  - It requires the egress disclaimer when exfiltration is discussed.
  - One retry with feedback is allowed; a second failure returns HTTP 422 instead of an uncited answer.
- **Storage and deployment.** DynamoDB, on-demand (ADR 0001). Lambda with a Function URL, chosen over API Gateway for the MVP (ADR 0003). Bedrock for the models. Path to production in `docs/architecture/aws-target.md`.

### 6:00–7:00 Where AI is and is not used

| Step | AI? | Why |
|---|---|---|
| Sanitize (strip analyst `note`), parse, normalize | No | Must be exact and repeatable |
| Correlate chain, phases, techniques, blast radius, gaps | No | Auditable rules with named sources |
| Extra parent techniques | Claude Haiku, bounded | Can only choose from IDs that the cited events already support |
| Phase narratives | Claude Haiku | Readable prose; citations are attached by code, not the model |
| Chat reasoning and tool use | Claude Sonnet 4.6 (ReAct, at most 4 tool rounds) | Free-form questions need judgment |
| Answers to the ten stock questions | No, built from cited events after verify | Highest-stakes answers stay deterministic and complete |
| Citation checking | No | A model must not grade its own citations |

### 7:00–8:00 Shortcuts taken (say these plainly)

- Single pack, single tenant; seeded users with JWT and no SSO.
- Running locally on DynamoDB Local; the AWS deployment is designed and containerized but not deployed.
- No CI pipeline yet; the golden eval is a local release gate.
- The deterministic stock answers trade natural phrasing for guaranteed coverage and citations.
- The investigation cache is keyed on the evidence hash, so rule changes need a manual rebuild.
- Technique count varies slightly between builds because the bounded Haiku step may add parent techniques.

### 8:00–9:30 With another day / another week

- **Day.**
  - GitHub Actions CI running unit tests, lint, and the eval without the live model (`--skip-appendix`).
  - Include the rule-pack version in the cache key.
  - Show a clear "database unavailable" error instead of a stack trace.
- **Week.**
  - Deploy to AWS with Bedrock Guardrails.
  - Stream SIEM events through EventBridge/SQS instead of reading a fixed file.
  - Let analysts confirm or reject findings, with an audit trail.
  - Turn containment steps into SOAR playbook actions.
  - Add a second evidence pack to the eval so correlation rules aren't tuned to one dataset.

## Trust and hallucination

- **Grounding by construction.** Timeline entries, findings, and blast items cannot be created without at least one citation; the Pydantic models enforce it.
- **Verification outside the model.** The verify node checks structured citations and every inline `EVT-*`, `ALT-*`, and `T####` reference against the incident. Unknown IDs fail closed.
- **Gaps are first-class output.**
  - Initial access is reported as *unconfirmed* even though WINWORD.EXE spawning a shell fits spear-phishing: there is no mail log.
  - Exfiltration is reported with *egress unconfirmed*: the cloud log shows an upload to an externally owned bucket, but no matching network flow exists.
- **Clean inputs and isolated test data.** Analyst `note` fields are stripped at ingest so the model can't copy the answer key. Golden eval data is never read by the live path.
- **Measured, not assumed.** The golden eval checks:
  - dataset integrity and `note` stripping;
  - that no invented IDs appear;
  - incident separation;
  - all ten questions × both roles.

## Agentic workflow design

- Separate graphs for build and chat. Building is batch work and deterministic; chat is interactive, bounded, and read-only.
- Tools give the agent evidence, not authority: read-only, scoped to the active pack, and capped at four rounds.
- Self-correction is bounded: one retry with the verifier's error as feedback, then a loud failure.
- Persona routing (analyst vs CISO) changes depth and tone, never the facts.

## Product thinking

- **Analyst**: speed to a defensible timeline, one-click access to raw evidence, and containment steps tied to specific events.
- **CISO**: three-sentence board summary, blast radius, and honest uncertainty.
- **The UI pushes back on overclaiming**: gaps sit next to findings, and the chat links to the panel that holds the evidence.

## Likely questions

- **Why is initial access unconfirmed?** The earliest event is Word spawning a hidden encoded PowerShell (T1204.002). That is consistent with a phishing document, but the pack has no email or mail-gateway telemetry, so the delivery vector is an inference, not evidence.
- **Why say egress is unconfirmed when the bucket owner is EXTERNAL?** The cloud-storage log records the upload; perimeter NetFlow has no matching flow from FILE-SRV-02. Two independent sources disagree, so the system reports both rather than picking one.
- **What happens when Bedrock is down?**
  - The build path falls back to deterministic summaries.
  - Chat fails loudly with an error rather than answering without citations.
- **How does this scale beyond one file?** Correlation runs over normalized events and does not depend on how the file is stored. In production, SIEM queries feed the same graph (`docs/architecture/data-flow.md`).
- **Are the stock answers templated?** They are built from cited evidence by code after the model's draft passes verification. Free-form questions keep the model's verified answer. That trade-off favours completeness and traceability for the questions an incident lead will certainly ask.
