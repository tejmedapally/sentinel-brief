# Quickstart / Validation Guide

**Synced**: 2026-12-23 · Prove feature `001-incident-investigation` end-to-end against [spec.md](./spec.md) and [contracts/](./contracts/).

## Prerequisites

- Python 3.12+, Node.js 20+, `uv`, AWS credentials with Amazon Bedrock access (`us-east-1`)
- LangSmith API key (optional locally for tracing) and the matching regional `LANGSMITH_ENDPOINT` (AWS US: `https://aws.api.smith.langchain.com`)
- Repo data: `data/siem_logs.json`, `data/attack/`

## Local setup

```powershell
# Backend
cd backend
uv sync
copy .env.example .env   # optional; edit BEDROCK_* / LANGSMITH_* including LANGSMITH_ENDPOINT
uv run uvicorn sentinel_brief.api.main:app --reload --port 8000

# Frontend (separate terminal)
cd frontend
npm install
npm start
```

Seeded dev users (see `backend/README.md`):
- `analyst` / `analyst123` (`soc_analyst`)
- `ciso` / `ciso123` (`ciso`)

Chat Q&A always runs through Amazon Bedrock (`us.anthropic.claude-sonnet-4-6`) with bounded read-only MCP tool calling and fail-closed citation verification.

## Validation scenarios

### V1 — Auth
1. Open `http://localhost:4200` → sign in as `analyst` → see display name + role (`SOC Analyst · Detail`).
2. Sign out → workspace APIs return `401` and route guards redirect to login.
3. Sign in as `ciso` → role reflected (`CISO · Compact`); Brief shows executive wording over the same underlying investigation facts.

### V2 — Load investigation
1. After sign-in, workspace calls `GET /investigations/state`, which returns the cached investigation for `siem_logs.json` or builds it once if missing/stale.
2. Investigations appear in the dropdown. Brief shows the pack start and end times as a label.
3. The build processes every event in the selected incident pack. Start/end times are display-only.

### V3 — Five evidence tabs, maximize, and citation overlay
1. Confirm the five stage tabs: **Brief** (Attack Brief owning Chronology + situation lead + step-scoped Blast/ATT&CK/Gaps), **Blast**, **Provenance**, **ATT&CK**, and **Gaps**. The investigation selector and **source legend** sit in the header.
2. Maximize any tab → expands across the stage while chat and chrome remain visible. Restore without losing context.
3. Select a phase in **Brief**, a host/account in **Blast**, or a technique in **ATT&CK** → inline chronological SIEM events resolve via `POST /investigations/citations/resolve`.
4. Click a citation chip (in chat or a panel) → opens the compact floating **Event / Alert Detail** overlay without shifting page layout; dismiss with Close or clicking outside.

### V4 — Chat deep-links & role consistency
1. Ask a generic panel question (e.g. *"Which MITRE ATT&CK techniques did the attacker use?"* or *"What is the blast radius?"*) → switches to that tab, hides decorative event chips, and provides clickable inline links + **View** button.
2. Ask a compound question (e.g. *"What ATT&CK techniques were used and what was the blast radius?"*) → answers both topics with View actions for both panels.
3. Ask a scoped question (e.g. *"Is there evidence of data exfiltration?"*, *"Tell me about T1059.001"*, *"What happened on WKSTN-07?"*) → switches to Brief/ATT&CK/Blast and directly selects that phase, technique, or host/account.
4. Ask *"Walk me through the full attack timeline…"* and *"What was the initial access vector…"* → the two answers are concise, cited, and distinct. Initial access stays unconfirmed because of `GAP-INITIAL-ACCESS`.

### V5 — Appendix A + golden gate (mandatory)
Run the fail-closed eval harness:

```powershell
cd backend
uv sync
uv run sentinel-brief-eval                  # full gate (Bedrock)
uv run sentinel-brief-eval --skip-appendix  # structural checks only (no LLM calls)
# equivalents:
#   uv run python -m sentinel_brief.scripts.run_eval
#   uv run python ../evals/run_eval.py
```

Expect **OVERALL: PASS** covering:
- dataset integrity (`242` events in `siem_logs.json`)
- `note` stripping on ingest (`pytest tests/unit/test_no_note_leak.py` also verifies)
- origin rules for the original-pack investigation
- single investigation (`main`)
- no invented citation IDs
- all 10 Appendix A questions × roles `soc_analyst` and `ciso` (cited answers)

Any regression exits non-zero. Golden files under `evals/golden/` are **eval-only** — never read by the live investigation path.

### V6 — Metrics (optional local)
Record wall time from `observability/metrics.py`: open → first cited timeline; full Appendix A pack — compare to the 6–8h manual baseline only with measured numbers.

## Expected outcomes

| Check | Pass criteria |
|-------|----------------|
| Login/logout | FR-001/002 |
| Cited timeline + Focus/pad | FR-005/005a–c/008, SC-001 |
| Origins + picker | FR-009–011b |
| Coverage gaps remain explicit | FR-007/008; FR-015 auto-enrichment is specified and currently unwired |
| Appendix A harness | FR-012/012a, SC-003 |
| Five tabs, maximize, overlay & deep-links | FR-019–024, SC-009 |
| LangSmith health | `GET /health` returns `langsmith: enabled` when the key and regional endpoint are configured |

## References

- API: [contracts/api-openapi.yaml](./contracts/api-openapi.yaml)
- MCP: [contracts/mcp-evidence-tools.md](./contracts/mcp-evidence-tools.md)
- State schema: [contracts/investigation-state.schema.json](./contracts/investigation-state.schema.json)
- Model: [data-model.md](./data-model.md)
- Decisions: [research.md](./research.md)
