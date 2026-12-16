# Quickstart / Validation Guide

Prove feature `001-incident-investigation` end-to-end against [spec.md](./spec.md) and [contracts/](./contracts/).

## Prerequisites

- Python 3.12+, Node.js 20+, `uv`, AWS account with Bedrock model access (for live LLM path)
- LangSmith API key (tracing)
- Repo data: `data/siem_logs_with_scenarios.json`, `data/siem_logs.json`
- After implement: `data/siem_enrichment_mock.json`, bundled ATT&CK under `data/attack/`

## Local setup (after scaffolding — see tasks)

```powershell
# Backend
cd backend
uv sync
$env:BEDROCK_REGION="us-east-1"
$env:LANGSMITH_API_KEY="..."
$env:JWT_SECRET="dev-only"
uv run uvicorn sentinel_brief.api.main:app --reload --port 8000

# Frontend (separate terminal)
cd frontend
npm install
npm start
```

Seeded users (document exact passwords in README at implement time): `analyst` / `ciso`.

## Validation scenarios

### V1 — Auth
1. Open app → sign in as analyst → see display name + role.  
2. Sign out → workspace APIs return 401.  
3. Sign in as ciso → role reflected; same investigation facts.

### V2 — Build + incident picker
1. After sign-in, trigger/open investigation build.  
2. Expect `enrichment_notice` banner when gaps auto-enriched (GAP-NO-EMAIL empty; GAP-EXFIL-EGRESS may fill from mock).  
3. Incident picker defaults to main/highest-severity case; switch to SCN cases; panels/chat scope changes.  
4. Alerts list still shows all source alerts (preservation).

### V3 — Panels + maximize
1. Confirm five panels: timeline, blast radius, provenance, ATT&CK, gaps.  
2. Maximize timeline → fills dashboard region; chat remains. Restore.  
3. Click a timeline step → citations resolve to real event IDs.

### V4 — Appendix A + golden gate (mandatory)
Run the fail-closed eval harness (preferred) or manual chat:

```powershell
cd backend
uv sync
$env:CHAT_MODE="offline"
uv run python -m sentinel_brief.scripts.run_eval
# equivalents:
#   uv run sentinel-brief-eval
#   uv run python ../evals/run_eval.py
```

Expect **OVERALL: PASS** covering:
- dataset integrity (242 base events ⊂ expanded pack)
- alert preservation + origin rules
- incident separation (`main`, `SCN-2026-0611-002`, `SCN-2026-0612-003`)
- no invented citation IDs
- all 10 Appendix A questions × roles `soc_analyst` and `ciso` (cited answers)

Any regression exits non-zero. Golden files under `evals/golden/` are **eval-only** — never read by live ingest/MCP.

### V5 — Integrity + no note leak
1. Covered by eval `dataset_integrity` + `note_strip` checks (242 base events; notes stripped on ingest).  
2. Sample LangSmith trace / API payloads: no `note` field, no golden paths.

### V6 — Metrics (optional local)
Record wall time: open→first cited timeline; full Appendix A pack — compare to 6–8h baseline narrative in reports only with measured numbers.

## Expected outcomes

| Check | Pass criteria |
|-------|----------------|
| Login/logout | FR-001/002 |
| Cited timeline | FR-005/008, SC-001 |
| Origins + alerts | FR-009–011 |
| Auto-enrich notice | FR-015 |
| Appendix A harness | FR-012/012a, SC-003 |
| Maximize UX | FR-022, SC-009 |

## References

- API: [contracts/api-openapi.yaml](./contracts/api-openapi.yaml)  
- MCP: [contracts/mcp-evidence-tools.md](./contracts/mcp-evidence-tools.md)  
- State schema: [contracts/investigation-state.schema.json](./contracts/investigation-state.schema.json)  
- Model: [data-model.md](./data-model.md)  
- Decisions: [research.md](./research.md)
