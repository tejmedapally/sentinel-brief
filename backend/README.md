# Sentinel Brief — Backend

Python 3.12+ FastAPI API (`sentinel_brief`) with dual LangGraph workflows (`investigation_graph` for sanitize → parse → [SigmaHQ | custom Sigma | PyOD outliers] → NetworkX correlate → blast/gaps → ATT&CK → dossier synthesis → verify → persist, and `graph` for hydrate → route → optional evidence retrieval → grounded chat + fail-closed citation verification) and in-process MCP evidence tools. Live evidence is `data/siem_logs.json`.

## Seeded users (v1)

| Username  | Role         | Password     |
|-----------|--------------|--------------|
| `analyst` | `soc_analyst` | `analyst123` |
| `ciso`    | `ciso`        | `ciso123`    |

Dev-only passwords (Argon2-hashed on startup). Change before any shared deploy.

## Configuration

Copy `backend/.env.example` to `backend/.env` and edit values.

```powershell
# Start DynamoDB Local (Docker) from repo root
docker compose up -d

cd backend
uv sync
uv run uvicorn sentinel_brief.api.main:app --reload --port 8000
```

Key environment variables:
- `DYNAMODB_ENDPOINT_URL`: `http://localhost:8001` for local Docker DynamoDB; leave blank for managed AWS DynamoDB (`DDB_TABLE_APP`, `DDB_TABLE_INVESTIGATIONS`)
- `BEDROCK_REGION` / `BEDROCK_MODEL_ID_NARRATE` / `BEDROCK_MODEL_ID_LIGHT`
- `LANGSMITH_TRACING` / `LANGSMITH_API_KEY` / `LANGSMITH_PROJECT` / `LANGSMITH_ENDPOINT`

## HTTP endpoints

- `GET /health`
- `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`
- `GET /investigations`, `POST /investigations/build`, `GET /investigations/state` (returns the cached pack investigation, building only if missing or stale), `GET /investigations/events`, `GET /investigations/events/{event_id}`, `POST /investigations/citations/resolve`
- `POST /chat` (returns verified citations, `panel_focus`, optional `focus_target`, and `workflow_trace`)

Full contract: `specs/001-incident-investigation/contracts/api-openapi.yaml`.

## Bedrock model pins

Defaults (override via env):

- `BEDROCK_MODEL_ID_NARRATE` = `us.anthropic.claude-sonnet-4-6`
- `BEDROCK_MODEL_ID_LIGHT` = `us.anthropic.claude-haiku-4-5-20251001-v1:0`

Grant model access in the AWS Bedrock console for `BEDROCK_REGION` (default `us-east-1`) and configure AWS credentials (`~/.aws/credentials` or IAM role). See `infra/README.md`.

## Tests & golden evaluation gate

```powershell
cd backend
uv sync
uv run pytest
uv run sentinel-brief-eval                  # full gate (Bedrock)
uv run sentinel-brief-eval --skip-appendix  # structural checks only
```

See repo `evals/` and `specs/001-incident-investigation/quickstart.md`.
