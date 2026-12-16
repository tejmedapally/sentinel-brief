---
description: "Task list for Incident Investigation Brief implementation"
---

# Tasks: Incident Investigation Brief

**Input**: Design documents from `/specs/001-incident-investigation/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/, quickstart.md

**Tests**: Golden evaluation harness is **required** (FR-012a / FR-017 / US7). Other unit/contract tests are optional unless noted.

**Organization**: Tasks grouped by user story for independent implementation and testing.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies)
- **[Story]**: Which user story this task belongs to (e.g., US1, US2)
- Include exact file paths in descriptions

## Path Conventions

- Backend: `backend/src/sentinel_brief/`, `backend/tests/`
- Frontend: `frontend/src/app/`
- Data: `data/`
- Evals: `evals/`

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Project initialization and basic structure

- [x] T001 Create monorepo layout per plan (`backend/`, `frontend/`, `data/`, `evals/`, `infra/`) matching `specs/001-incident-investigation/plan.md` structure
- [x] T002 Initialize Python 3.12+ backend with `uv` / `backend/pyproject.toml` (FastAPI, pydantic, passlib, PyJWT, LangGraph, langchain-aws, MCP, LangSmith, pytest)
- [x] T003 [P] Scaffold Angular 19+ app in `frontend/` with standalone components and theme tokens under `frontend/src/styles/`
- [x] T004 [P] Add root/backend README seed-user placeholders and env sample in `backend/.env.example` (JWT_SECRET, BEDROCK_*, LANGSMITH_*, DynamoDB/table names, evidence paths)
- [x] T005 [P] Add `backend/Dockerfile` with Lambda Web Adapter / Mangum entry for FastAPI
- [x] T006 [P] Ensure evidence fixtures present: `data/siem_logs.json`, `data/siem_logs_with_scenarios.json`; create stub `data/siem_enrichment_mock.json` and `data/attack/` version metadata placeholder

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Core infrastructure that MUST be complete before ANY user story

**⚠️ CRITICAL**: No user story work can begin until this phase is complete

- [x] T007 Define Pydantic domain models in `backend/src/sentinel_brief/models/` citing `data-model.md` for `UserAccount.user_id`, `UserAccount.username`, `UserAccount.password_hash`, `UserAccount.display_name`, `UserAccount.role`, `EvidenceEvent.event_id`, `EvidenceEvent.source_type`, `EvidenceEvent.timestamp`, `EvidenceEvent.event_name`, `EvidenceEvent.raw_fields`, `EvidenceEvent.retrieval`, `SourceAlert.alert_id`, `SourceAlert.scenario_id`, `SourceAlert` name/severity/timestamp, `SourceAlert.related_event_ids`, `SourceAlert.source_system`, `Citation.ref_type`, `Citation.ref_id`, `Citation.source_type`, `Citation.timestamp`, `Citation.in_context_pad`
- [x] T008 [P] Implement config loader in `backend/src/sentinel_brief/config.py` (paths, model IDs, pad default 60, table names)
- [x] T009 [P] Implement repository ports + DynamoDB/on-disk adapters in `backend/src/sentinel_brief/storage/` for users/sessions and `InvestigationState` TTL cache (local fake allowed behind same interface)
- [x] T010 Implement seeded auth (hash verify, JWT issue/validate, logout denylist optional) in `backend/src/sentinel_brief/auth/` citing `data-model.md` `UserAccount.password_hash`, `UserAccount.role`
- [x] T011 [P] Create FastAPI app shell + CORS + bearer dependency in `backend/src/sentinel_brief/api/main.py` and `backend/src/sentinel_brief/api/deps.py`
- [x] T012 Wire OpenAPI-aligned auth routes `POST /auth/login`, `POST /auth/logout`, `GET /auth/me` in `backend/src/sentinel_brief/api/routes_auth.py` per `contracts/api-openapi.yaml`
- [x] T013 Implement ingest loader in `backend/src/sentinel_brief/ingest/` — load pack, strip `note`, integrity hash, never mutate source files (FR-004)
- [x] T014 [P] Implement window helpers in `backend/src/sentinel_brief/ingest/window.py` — focus → query with `context_pad_minutes`, clamp to collection bounds, set `in_context_pad` citing `data-model.md` `InvestigationState.window_start`, `InvestigationState.window_end`, `InvestigationState.context_pad_minutes`, `InvestigationState.query_start`, `InvestigationState.query_end` and Context-pad labeling
- [x] T015 [P] Implement in-process MCP evidence server stubs in `backend/src/sentinel_brief/mcp_evidence/` per `contracts/mcp-evidence-tools.md` (`search_events`, `get_event`, `list_alerts`, `query_siem_enrichment`)
- [x] T016 [P] Add LangSmith tracing helpers (no note/golden/secrets) in `backend/src/sentinel_brief/observability/langsmith.py`
- [x] T017 [P] Add Angular auth core (login form, token store, interceptor, auth guard) in `frontend/src/app/core/auth/`
- [x] T018 [P] Add Angular API client skeleton in `frontend/src/app/shared/api/` matching `contracts/api-openapi.yaml`
- [x] T019 Scaffold workspace shell (chrome, sign-out, empty states) in `frontend/src/app/features/workspace/`

**Checkpoint**: Auth + ingest + storage + API/UI shells ready — user stories can begin

---

## Phase 3: User Story 1 - Reconstruct a cited attack timeline (Priority: P1) 🎯 MVP

**Goal**: Authenticated analyst can build an investigation and see a chronological cited attack timeline with uncertainty where evidence is missing.

**Independent Test**: Sign in as analyst, open/build investigation on primary pack, view cited timeline phases with resolvable event IDs; unconfirmed steps labeled clearly.

### Implementation for User Story 1

- [x] T020 [P] [US1] Extend models for `TimelineEntry` and `InvestigationState` in `backend/src/sentinel_brief/models/` citing `data-model.md` `TimelineEntry.incident_id`, `TimelineEntry` order/phase, `TimelineEntry.summary`, `TimelineEntry.citations`, `InvestigationState.investigation_id`, `InvestigationState.evidence_hash`, `InvestigationState.built_at`, `InvestigationState.incidents`, `InvestigationState.active_incident_id`, `InvestigationState.attack_catalogue_version`
- [x] T021 [US1] Implement deterministic correlation timeline builder in `backend/src/sentinel_brief/correlate/timeline.py` (phases, citations ≥1, no invented IDs)
- [x] T022 [US1] Implement investigation build orchestrator (filter window → ingest → timeline → persist state) in `backend/src/sentinel_brief/correlate/build.py`
- [x] T023 [US1] Implement `POST /investigations/build` and `GET /investigations/state` in `backend/src/sentinel_brief/api/routes_investigations.py` per `contracts/api-openapi.yaml` and `contracts/investigation-state.schema.json`
- [x] T024 [US1] Add citation resolve helper (event/alert lookup) in `backend/src/sentinel_brief/correlate/citations.py` citing `data-model.md` `Citation.ref_type`, `Citation.ref_id`, `Citation.timestamp`
- [x] T025 [US1] Wire frontend build-on-open + Refresh + timeline panel (read-only list with citation drill-down) in `frontend/src/app/features/workspace/panels/timeline-panel.component.ts` and workspace container
- [x] T026 [US1] Show building/empty/ready states for timeline in `frontend/src/app/features/workspace/`

**Checkpoint**: US1 MVP — cited timeline works end-to-end with auth

---

## Phase 4: User Story 2 - Preserve alerts and show finding provenance (Priority: P1)

**Goal**: All source alerts preserved; findings labeled by origin; distinct incidents via picker with default = main/highest severity.

**Independent Test**: With `siem_logs_with_scenarios.json`, all alerts appear unchanged; origins correct for alerted vs investigation-only; picker switches active incident scope.

### Implementation for User Story 2

- [x] T027 [P] [US2] Extend models for `Finding`, `Incident`, alerts on state in `backend/src/sentinel_brief/models/` citing `data-model.md` `Finding.finding_id`, `Finding.incident_id`, `Finding.origin`, `Finding.confidence`, `Finding.confidence_reason`, `Finding.citations`, `Incident.incident_id`, `Incident.title`, `Incident.severity_rank`, `Incident.is_default_candidate`, `Incident.summary`, `InvestigationState.all_alerts`
- [x] T028 [US2] Implement alert passthrough + origin labeling in `backend/src/sentinel_brief/correlate/origins.py` (FR-009/FR-010); never rewrite `SourceAlert.alert_id`
- [x] T029 [US2] Implement multi-incident split heuristics in `backend/src/sentinel_brief/correlate/incidents.py` (main vs SCN cases; no merge without linking citations)
- [x] T030 [US2] Default `active_incident_id` to max `severity_rank` / main intrusion on build in `backend/src/sentinel_brief/correlate/build.py` citing `data-model.md` `InvestigationState.active_incident_id`, `Incident.severity_rank`
- [x] T031 [US2] Support `GET /investigations/state?incident_id=` active switch without rebuild in `backend/src/sentinel_brief/api/routes_investigations.py`
- [x] T032 [US2] Add provenance panel + incident picker UI in `frontend/src/app/features/workspace/panels/provenance-panel.component.ts` and `frontend/src/app/features/workspace/incident-picker.component.ts`
- [x] T033 [US2] Scope timeline/panels to active incident in `frontend/src/app/features/workspace/`

**Checkpoint**: US1+US2 — alerts preserved, origins, incident picker

---

## Phase 5: User Story 3 - Map ATT&CK and assess blast radius (Priority: P2)

**Goal**: Technique mappings (id/name/direct|inferred), blast-radius hosts/accounts with citations, explicit coverage gaps.

**Independent Test**: From a built investigation, list ATT&CK techniques and blast-radius entities with citations; gaps list absent channels (e.g. email).

### Implementation for User Story 3

- [x] T034 [P] [US3] Bundle/load ATT&CK catalogue API in `backend/src/sentinel_brief/attack/catalogue.py` + refresh script `backend/scripts/refresh_attack.py`; store under `data/attack/`
- [x] T035 [P] [US3] Extend models for blast/gaps/techniques citing `data-model.md` `Finding.attack_techniques`, `BlastRadiusItem.kind`, `BlastRadiusItem.value`, `BlastRadiusItem.incident_id`, `BlastRadiusItem.citations`, `CoverageGap.gap_id`, `CoverageGap.description`, `CoverageGap.limits_confidence_for`, `CoverageGap.enrichment_attempted`, `CoverageGap.enrichment_outcome`
- [x] T036 [US3] Implement blast-radius extraction in `backend/src/sentinel_brief/correlate/blast_radius.py`
- [x] T037 [US3] Implement gap detection (missing sources / unconfirmed exfil) in `backend/src/sentinel_brief/correlate/gaps.py`
- [x] T038 [US3] Implement ATT&CK mapping from structured findings (catalogue lookup; optional light LLM assist later) in `backend/src/sentinel_brief/attack/map_findings.py`
- [x] T039 [US3] Include techniques/blast/gaps in build output + state schema serialization in `backend/src/sentinel_brief/correlate/build.py`
- [x] T040 [P] [US3] Add ATT&CK, blast-radius, and gaps panels in `frontend/src/app/features/workspace/panels/attack-panel.component.ts`, `blast-panel.component.ts`, `gaps-panel.component.ts`

**Checkpoint**: US3 — ATT&CK, blast radius, gaps visible

---

## Phase 6: User Story 4 - Ask investigation questions by role (Priority: P2)

**Goal**: Role-aware chat over cached `InvestigationState` with fail-closed citation verification; sign-out clears access.

**Independent Test**: Login as each role; ask same factual question — citations match, tone differs; analyst containment question gets operational steps; logout blocks APIs.

### Implementation for User Story 4

- [x] T041 [P] [US4] Add `ChatTurn` model citing `data-model.md` `ChatTurn.role`, `ChatTurn.message`, `ChatTurn.incident_id`, `ChatTurn.citations`, `ChatTurn.panel_focus`, `ChatTurn.template_id`, `ChatTurn.template_version`
- [x] T042 [P] [US4] Versioned role prompt templates in `backend/src/sentinel_brief/agents/prompts/soc_analyst.md` and `ciso.md`
- [x] T043 [US4] Implement LangGraph graph (context packer → narrate → verify) in `backend/src/sentinel_brief/agents/graph.py` using Bedrock via langchain-aws; read state only (no full rebuild)
- [x] T044 [US4] Implement citation verifier fail-closed in `backend/src/sentinel_brief/guardrails/citations.py` + tool-result injection guards in `backend/src/sentinel_brief/guardrails/tool_guards.py`
- [x] T045 [US4] Implement `POST /chat` in `backend/src/sentinel_brief/api/routes_chat.py` per `contracts/api-openapi.yaml` (409 if not ready, 422 on verify fail)
- [x] T046 [US4] Wire chat panel UI + panel_focus handling in `frontend/src/app/features/workspace/chat-panel.component.ts`
- [x] T047 [US4] Ensure logout clears token and guards workspace routes in `frontend/src/app/core/auth/`

**Checkpoint**: US4 — cited role-aware Q&A working

---

## Phase 7: User Story 5 - Situational dashboard with visual panels (Priority: P2)

**Goal**: Clean themed workspace: time-window control + context-pad affordance, five panels, maximize/restore, role density, citation inspect.

**Independent Test**: All five panels visible; maximize fills dashboard region with chat visible; restore keeps context; pad notice when focus narrowed; click item shows citations.

### Implementation for User Story 5

- [x] T048 [US5] Implement shared panel chrome (theme tokens, maximize/restore, citation drawer) in `frontend/src/app/shared/ui/`
- [x] T049 [US5] Implement time-range control + context-pad indicator (default full collection; rebuild on change) in `frontend/src/app/features/workspace/time-window.component.ts` passing `window_start`, `window_end`, `context_pad_minutes` to build API
- [x] T050 [US5] Compose final workspace layout (chat + five panels + picker + window) in `frontend/src/app/features/workspace/workspace.page.ts` per FR-019–FR-024
- [x] T051 [US5] Apply role-based density defaults (analyst detail vs CISO compact) in `frontend/src/app/features/workspace/` without changing underlying facts
- [x] T052 [US5] Label `in_context_pad` evidence in panels/citations UI citing Context-pad labeling in `data-model.md`
- [x] T053 [US5] Empty-window and in-progress UX polish in `frontend/src/app/features/workspace/`

**Checkpoint**: US5 — full situational dashboard UX

---

## Phase 8: User Story 7 - Quality gate for investigation correctness (Priority: P2)

**Goal**: Single-command golden eval covering reconstruction, alerts, origins, citations, Appendix A × 2 roles; eval data isolated from live path.

**Independent Test**: Run eval CLI — pass on good build; fail if invented IDs or dropped alerts.

### Tests / harness for User Story 7 (REQUIRED)

- [x] T054 [P] [US7] Author golden expected outcomes under `evals/golden/` (main, SCN-0611, SCN-0612, alert preservation, origins) — never readable by live ingest/MCP
- [x] T055 [P] [US7] Author Appendix A question fixtures × `soc_analyst`/`ciso` under `evals/golden/appendix_a/`
- [x] T056 [US7] Implement eval runner CLI in `evals/run_eval.py` or `backend/scripts/run_eval.py` (one command per quickstart) scoring citations, no invented IDs, alert preservation, incident separation, Appendix A
- [x] T057 [US7] Add dataset integrity check (base event count vs `data/siem_logs.json`) in `evals/checks/integrity.py`
- [x] T058 [US7] Document eval command in `specs/001-incident-investigation/quickstart.md` / root README; gate: fail closed on regressions

**Checkpoint**: US7 — golden eval runnable as release gate

---

## Phase 9: User Story 6 - Auto-enrich gaps and tell the user (Priority: P3)

**Goal**: On gap detect during build, auto-call MCP enrichment mock, re-correlate if needed, show user-facing notice; empty results keep cannot-confirm.

**Independent Test**: Known gap scenario triggers enrichment; notice visible; empty mock does not invent evidence; traces show tool call.

### Implementation for User Story 6

- [x] T059 [US6] Populate `data/siem_enrichment_mock.json` with hit + empty fixtures for gap keys
- [x] T060 [US6] Implement MCP `query_siem_enrichment` against mock in `backend/src/sentinel_brief/mcp_evidence/enrichment.py` marking `EvidenceEvent.retrieval` = `enrichment` citing `data-model.md` `EvidenceEvent.retrieval`
- [x] T061 [US6] Hook auto-enrich into build pipeline after gap detect; set `InvestigationState.enrichment_notice` and update `CoverageGap.enrichment_attempted` / `CoverageGap.enrichment_outcome` citing `data-model.md`
- [x] T062 [US6] Surface enrichment notice in API responses and UI banner in `frontend/src/app/features/workspace/`
- [x] T063 [US6] Ensure LangSmith traces enrichment calls without note/golden leakage in `backend/src/sentinel_brief/observability/`

**Checkpoint**: US6 — transparent auto-enrich complete

---

## Phase 10: Polish & Cross-Cutting Concerns

**Purpose**: Deployability, metrics, hardening across stories

- [x] T064 [P] Pin Bedrock model IDs in `backend/src/sentinel_brief/config.py` and document region access
- [x] T065 [P] Add timing metrics hooks (time-to-first-cited-timeline, Appendix A pack duration) in `evals/` / `backend/src/sentinel_brief/observability/metrics.py` for SC-001/SC-005
- [x] T066 [P] Lambda packaging smoke (Docker build) + notes for S3/CloudFront UI deploy in `infra/README.md`
- [x] T067 Run quickstart.md validation scenarios V1–V5 locally; fix gaps
- [x] T068 [P] Redaction audit: no `note` in API payloads or sample traces (`backend/tests/unit/test_no_note_leak.py` optional but recommended)
- [x] T069 Sync architecture links / ADR stubs optional under `docs/adr/` for DynamoDB, context pad, Function URL vs API Gateway

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: No dependencies
- **Foundational (Phase 2)**: Depends on Setup — **BLOCKS** all user stories
- **US1 (Phase 3)**: After Foundational — MVP
- **US2 (Phase 4)**: After US1 timeline/build exists (extends correlate + UI)
- **US3 (Phase 5)**: After US1/US2 state shape (adds ATT&CK/blast/gaps)
- **US4 (Phase 6)**: After InvestigationState ready (chat reads cache); auth already in Phase 2
- **US5 (Phase 7)**: After panels data from US1–US3 and chat from US4 (layout integration)
- **US7 (Phase 8)**: After core build + chat paths exist; can start golden authoring earlier in parallel
- **US6 (Phase 9)**: After gap detection (US3) and MCP stubs (Phase 2)
- **Polish (Phase 10)**: After desired stories complete

### User Story Dependencies

- **US1 (P1)**: Foundation only
- **US2 (P1)**: Builds on US1 correlate/build
- **US3 (P2)**: Builds on US1/US2 incidents/findings
- **US4 (P2)**: Needs ready `InvestigationState` (US1+); stronger with US2/US3 facts
- **US5 (P2)**: Integrates US1–US4 UI surfaces
- **US7 (P2)**: Needs build (+ chat for Appendix A); golden files [P] early
- **US6 (P3)**: Needs gaps (US3) + MCP

### Parallel Opportunities

- Phase 1: T003–T006 parallel
- Phase 2: T008, T009, T015–T018 parallel after T007 models start
- US3: T034/T035 parallel; T040 panels parallel with backend map
- US4: T041/T042 parallel
- US7: T054/T055 parallel anytime after scenarios known
- Polish: T064–T066, T068–T069 parallel

---

## Parallel Example: User Story 1

```bash
# After foundation:
Task: "Extend TimelineEntry/InvestigationState models — T020"
# Then sequential build path:
Task: "Timeline builder — T021"
Task: "Build orchestrator — T022"
Task: "API routes — T023"
# UI can start once API contract stable:
Task: "Timeline panel — T025"
```

## Parallel Example: User Story 7

```bash
Task: "Author golden scenarios — T054"
Task: "Author Appendix A fixtures — T055"
# After runner exists:
Task: "Integrity check — T057"
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Phase 1 Setup  
2. Phase 2 Foundational  
3. Phase 3 US1 (auth already in foundation)  
4. **STOP and VALIDATE**: cited timeline independently  
5. Demo if needed  

### Incremental Delivery

1. Setup + Foundational → foundation ready  
2. US1 → cited timeline MVP  
3. US2 → alerts, origins, incident picker  
4. US3 → ATT&CK, blast, gaps  
5. US4 → role chat + verifier  
6. US5 → dashboard UX polish  
7. US7 → golden eval gate  
8. US6 → auto-enrich notice  
9. Polish → metrics + deploy notes  

### Suggested MVP scope

**US1 + foundational auth** (sign-in, build, cited timeline). Next must-have for interview demo: **US2** (alerts/origins/picker) then **US4** (chat) and **US7** (eval).

---

## Notes

- [P] = different files, no incomplete-task dependencies  
- Cite `data-model.md` fields in implementing tasks — do not fork constraints  
- Live path must never read `evals/golden/` or `note`  
- Prefer DynamoDB repository interface even when local fake is used  
- Commit after each task or logical group  
- Next command: `/speckit-implement`
