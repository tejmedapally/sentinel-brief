# Infrastructure notes (T066)

## API — Lambda container (Function URL)

Local smoke build from `backend/` (requires Docker Desktop / daemon running):

```powershell
cd backend
docker build -t sentinel-brief-api:local .
# Optional run (maps web adapter port):
docker run --rm -p 8080:8080 `
  -e JWT_SECRET=dev-only `
  -e STORAGE_BACKEND=memory `
  -e CHAT_MODE=offline `
  sentinel-brief-api:local
```

Dockerfile uses:

- `ghcr.io/astral-sh/uv:python3.12-bookworm-slim`
- AWS Lambda Web Adapter (`/opt/extensions/lambda-adapter`)
- `uvicorn sentinel_brief.api.main:app` on port 8080

Evidence packs / ATT&CK catalogue are env-path configured (`EVIDENCE_PACK_PATH`, `ATTACK_CATALOGUE_PATH`) — bake into the image or mount at deploy time.

Alternate entry for API Gateway + Mangum: `sentinel_brief.api.lambda_handler` (if present).

## UI — S3 + CloudFront

1. Build the SPA: `cd frontend && npm ci && npm run build`
2. Sync `frontend/dist/sentinel-brief-ui/browser` (or current Angular output) to an S3 bucket
3. Front with CloudFront; set SPA error pages to `index.html` for client routing
4. Point the UI `API_BASE_URL` / environment config at the Lambda Function URL (CORS already allows local + configured origins)

## Bedrock region access (T064)

Pinned model IDs live in `backend/src/sentinel_brief/config.py` / `.env.example`:

| Env | Default pin | Role |
|-----|-------------|------|
| `BEDROCK_MODEL_ID_NARRATE` | `anthropic.claude-sonnet-4-20250514-v1:0` | Synthesis |
| `BEDROCK_MODEL_ID_LIGHT` | `anthropic.claude-haiku-4-20250514-v1:0` | Routine |

Grant **model access** in the AWS Bedrock console for `BEDROCK_REGION` (default `us-east-1`) before enabling `CHAT_MODE=bedrock` or `auto` with credentials.

## Related ADRs

See `docs/adr/` for DynamoDB, context pad, and Function URL vs API Gateway decisions.
