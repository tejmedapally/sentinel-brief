# ADR 0001 — DynamoDB on-demand for app + investigation cache

- **Status**: Accepted (v1)
- **Date**: 2026-12-15

## Context

Sentinel Brief needs durable user/session metadata and a short-lived `InvestigationState` cache without operating RDS or Redis for the MVP.

## Decision

Use **DynamoDB on-demand** tables (`DDB_TABLE_APP`, `DDB_TABLE_INVESTIGATIONS`) with TTL on investigation cache items. Local/dev may use `STORAGE_BACKEND=memory`.

## Consequences

- Near-zero idle cost; scales with investigation rebuilds
- Single-item cache key per user (`user:{id}:investigation`)
- Cross-region / multi-tenant partitioning deferred
