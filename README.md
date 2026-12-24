# Sentinel Brief

Authenticated SIEM investigation workspace (Angular 22 + FastAPI) for the Meridian Health Partners synthetic pack (`data/siem_logs.json`): a **Summary** landing page (severity, event counts, next steps, leadership decisions), cited chronology (**Attack Brief**), **Blast**, **ATT&CK**, **Gaps**, and **Logs** tabs, role-aware chat with panel/entity deep-links and a floating citation overlay, and a fail-closed golden evaluation gate. A later SIEM JSON is loaded as a second investigation.

## Layout

| Path | Purpose |
|------|---------|
| `backend/` | FastAPI API (`sentinel_brief`), dual LangGraph workflows, MCP evidence tools |
| `frontend/` | Angular 22 SPA (`sentinel-brief-ui`) |
| `data/` | Original SIEM pack (`siem_logs.json`), slim ATT&CK index, SigmaHQ and custom Sigma rules, and canonical field map |
| `evals/` | Golden pack + `run_eval.py` (release gate) |
| `docs/` | Architecture DFDs, AWS target, ADRs, engineering standards, [interview walkthrough](docs/interview-walkthrough.md) |
| `infra/` | Container Lambda / S3+CloudFront / Bedrock deployment notes |
| `specs/001-incident-investigation/` | Spec, plan, data model, OpenAPI/JSON contracts, quickstart |

## Local run

```powershell
# DynamoDB Local (Docker)
docker compose up -d

# Backend
cd backend
uv sync
copy .env.example .env   # sets DYNAMODB_ENDPOINT_URL=http://localhost:8001, BEDROCK_*, LANGSMITH_*
uv run uvicorn sentinel_brief.api.main:app --reload --port 8000

# Frontend (separate terminal)
cd frontend
npm install
npm start
```

Seeded dev users (see `backend/README.md`): `analyst` / `analyst123` (`soc_analyst`) and `ciso` / `ciso123` (`ciso`).

Chat Q&A uses Claude Sonnet on Amazon Bedrock (`us.anthropic.claude-sonnet-4-6`) with read-only MCP evidence tools (`search_events`, `get_event`, `lookup_attack_technique`, `get_graph_slice`) and a fail-closed citation verifier.

## Golden evaluation gate (US7)

Fail-closed single command (from `backend/`):

```powershell
cd backend
uv sync
uv run sentinel-brief-eval                  # full gate including live Bedrock Appendix A
uv run sentinel-brief-eval --skip-appendix  # structural / correlation checks only (no LLM calls)
```

Scores the exact attack chain, hosts and accounts, exfiltration status (including with the upload removed), each detector, origins, citation invent-checks, dataset integrity, `note` stripping, and all 10 Appendix A questions × both roles. Golden data lives only under `evals/golden/` and must not be read by the live investigation path.

Full validation scenarios: [specs/001-incident-investigation/quickstart.md](specs/001-incident-investigation/quickstart.md).
