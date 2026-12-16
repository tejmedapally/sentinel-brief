# Sentinel Brief — Architecture Pack

CCAR-P-aligned design artifacts for the investigation product.

| Document | Purpose |
|----------|---------|
| [data-flow.md](./data-flow.md) | Logical DFDs: production SIEM plane vs Brief investigation plane; v1 fixture path; time-window rebuild |
| [aws-target.md](./aws-target.md) | Production AWS architecture (WAF, API Gateway, DynamoDB, EventBridge/SQS/SNS, Bedrock Guardrails, workers) + MVP cheap DB/cache choice |

**Related:** [engineering-standards.md](../engineering-standards.md) · [plan](../../specs/001-incident-investigation/plan.md) · [constitution](../../.specify/memory/constitution.md) · ADRs: [DynamoDB](../adr/0001-dynamodb-on-demand.md) · [context pad](../adr/0002-context-pad.md) · [Function URL vs API Gateway](../adr/0003-function-url-vs-api-gateway.md) · [infra deploy notes](../../infra/README.md)

**Principle:** SIEM remains system of record for live events/alerts. Sentinel Brief builds and serves a cited **`InvestigationState`**; chat and panels read that state, not the firehose.
