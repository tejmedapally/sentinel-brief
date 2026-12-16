# Sentinel Brief — Backend

Python FastAPI API (`sentinel_brief`).

## Seeded users (v1)

| Username  | Role         | Password     |
|-----------|--------------|--------------|
| `analyst` | `soc_analyst` | `analyst123` |
| `ciso`    | `ciso`        | `ciso123`    |

Dev-only passwords. Change before any shared deploy.

## Configuration

Copy `backend/.env.example` to `backend/.env` and edit values.

```powershell
cd backend
uv sync
uv run uvicorn sentinel_brief.api.main:app --reload --port 8000
```

## Bedrock model pins

Defaults (override via env):

- `BEDROCK_MODEL_ID_NARRATE` = `anthropic.claude-sonnet-4-20250514-v1:0`
- `BEDROCK_MODEL_ID_LIGHT` = `anthropic.claude-haiku-4-20250514-v1:0`

Grant model access in the AWS Bedrock console for `BEDROCK_REGION` (default `us-east-1`) before using `CHAT_MODE=bedrock` / `auto` with credentials. See `infra/README.md`.

## Golden evaluation gate

```powershell
cd backend
uv sync
$env:CHAT_MODE="offline"
uv run python -m sentinel_brief.scripts.run_eval
# or: uv run sentinel-brief-eval
```

See repo `evals/` and `specs/001-incident-investigation/quickstart.md`.
