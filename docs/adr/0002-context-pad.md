# ADR 0002 — Focus window + context pad

- **Status**: Accepted (v1)
- **Date**: 2026-12-15

## Context

Analysts need a selectable focus window over the SIEM collection range, while correlation benefits from a small surrounding pad of evidence without silently expanding “focus.”

## Decision

- User selects **focus** (`window_start` / `window_end`); default = full collection range
- **Context pad** (default 60 minutes) expands the **query** bounds, clamped to collection
- Evidence only in the pad is labeled `in_context_pad: true`
- Full-collection focus ⇒ pad is a no-op

## Consequences

- Citations and UI must surface pad labels (FR / data-model)
- Evidence hash includes focus + pad + query bounds
