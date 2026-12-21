# ADR 0001 — DynamoDB on-demand for app + investigation cache

- **Status**: Accepted (v1)
- **Date**: 2026-12-15

## Context

Sentinel Brief needs durable user/session metadata and a short-lived `InvestigationState` cache without operating RDS or Redis for the MVP.

## Decision

Use **DynamoDB on-demand** tables (`DDB_TABLE_APP`, `DDB_TABLE_INVESTIGATIONS`) with TTL on investigation cache items. Local/dev uses **DynamoDB Local** via Docker (`docker compose up -d`, `DYNAMODB_ENDPOINT_URL=http://localhost:8001`); AWS leaves `DYNAMODB_ENDPOINT_URL` blank to target managed Amazon DynamoDB.

## Consequences

- Near-zero idle cost; scales with investigation rebuilds
- Single-item cache key per user (`user:{id}:investigation`)
- Cross-region / multi-tenant partitioning deferred
