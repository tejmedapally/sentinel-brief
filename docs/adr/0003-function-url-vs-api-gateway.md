# ADR 0003 — Lambda Function URL (v1) vs API Gateway (target)

- **Status**: Accepted for MVP; target evolves
- **Date**: 2026-12-15

## Context

We need a low-ops HTTPS API for the Angular SPA with JWT auth, while retaining a path to WAF / Cognito / richer edge controls later.

## Decision

- **v1**: FastAPI on Lambda via **Function URL** + Lambda Web Adapter (see `backend/Dockerfile`, `infra/README.md`)
- **Target**: CloudFront + **WAF** → API Gateway (+ Cognito) in front of the same FastAPI app (Mangum or container)

## Consequences

- Faster local/demo deploy; CORS configured on the app
- Production hardening (WAF, Cognito authorizers) lands behind API Gateway without rewriting domain logic
