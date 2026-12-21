# Infrastructure notes (T066)

## API — Lambda container (Function URL)

Local smoke build from `backend/` (requires Docker Desktop / daemon running):

```powershell
cd backend
docker build -t sentinel-brief-api:local .
# Optional run (maps web adapter port):
docker run --rm -p 8080:8080 `
  -e JWT_SECRET=dev-only `
  -e DYNAMODB_ENDPOINT_URL=http://host.docker.internal:8001 `
  sentinel-brief-api:local
```

Dockerfile uses:

- `ghcr.io/astral-sh/uv:python3.12-bookworm-slim`
- AWS Lambda Web Adapter (`/opt/extensions/lambda-adapter`)
- `uvicorn sentinel_brief.api.main:app` on port 8080

Evidence packs / ATT&CK catalogue are env-path configured (`EVIDENCE_PACK_PATH`, `ATTACK_CATALOGUE_PATH`) — bake into the image or mount at deploy time.

Alternate entry for API Gateway + Mangum: `sentinel_brief.lambda_handler:handler` (`backend/src/sentinel_brief/lambda_handler.py`).

## UI — S3 + CloudFront

1. Build the SPA: `cd frontend && npm ci && npm run build`
2. Sync `frontend/dist/sentinel-brief-ui/browser` (or current Angular output) to an S3 bucket
3. Front with CloudFront; set SPA error pages to `index.html` for client routing
4. Point the UI `API_BASE_URL` / environment config at the Lambda Function URL (CORS already allows local + configured origins)

## Bedrock region access (T064)

Pinned model IDs live in `backend/src/sentinel_brief/config.py` / `.env.example`:

| Env | Default pin | Role |
|-----|-------------|------|
| `BEDROCK_MODEL_ID_NARRATE` | `us.anthropic.claude-sonnet-4-6` | Synthesis |
| `BEDROCK_MODEL_ID_LIGHT` | `us.anthropic.claude-haiku-4-5-20251001-v1:0` | Routine |

Grant **model access** in the AWS Bedrock console for `BEDROCK_REGION` (default `us-east-1`) and attach Bedrock invoke permissions to the Lambda execution role.

## Related ADRs

See `docs/adr/` for DynamoDB, context pad, and Function URL vs API Gateway decisions.
