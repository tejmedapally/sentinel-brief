# ADR 0002 — Focus window + context pad

- **Status**: Superseded (assignment ingest processes every incident event)
- **Date**: 2026-12-15
- **Superseded**: 2026-12-23

## Context

Analysts need a selectable focus window over the SIEM collection range, while correlation benefits from a small surrounding pad of evidence without silently expanding “focus.”

## Decision (original)

- User selects **focus** (`window_start` / `window_end`); default = full collection range
- **Context pad** (default 60 minutes) expands the **query** bounds, clamped to collection
- Evidence only in the pad is labeled `in_context_pad: true`
- Full-collection focus ⇒ pad is a no-op

## Current product

- Builds process every event in the selected SIEM pack.
- `window_start` / `window_end` remain on `InvestigationState` so Brief can show start and end times.
- Chat `search_events` may still accept optional `time_start` / `time_end` as a tool query, not as ingest filtering.

## Consequences

- Citations and UI no longer surface pad labels
- Evidence hash is the pack hash after `note` stripping
