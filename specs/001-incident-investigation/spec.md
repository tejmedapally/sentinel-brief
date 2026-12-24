# Feature Specification: Incident Investigation Brief

**Feature Branch**: `001-incident-investigation`

**Created**: 2026-12-12

**Status**: Implemented (Synced 2026-12-23)

**Input**: User description: "Build Sentinel Brief — authenticated investigation product over SIEM evidence: cited timeline, ATT&CK mapping, blast radius, role-aware answers, chat plus situational visual dashboard (timeline, blast radius, ATT&CK, gaps), enrichment against evidence store, measurable quality vs manual 6–8h baseline."

## Clarifications

### Session 2026-12-12

- Q: How should the workspace handle multiple distinct incidents in the same evidence window? → A: Incident picker — one active incident at a time; chat and panels scoped to it (Option B).
- Q: When should the product build or refresh cited investigation results after sign-in? → A: Build on open/Refresh; cache until Refresh or enrichment updates evidence (Option B).
- Q: Who may trigger SIEM/evidence enrichment when a coverage gap is flagged? → A: System auto-enriches on detected gaps; user is informed that the agent did extra work to pull missing details and finalize the investigation (Option C + transparency notice).
- Q: When several incidents exist, which one is active by default on first open? → A: Default to the main/highest-severity incident; others remain in the picker (Option A).
- Q: How should maximizing a dashboard panel work? → A: Expand into the dashboard region; chat and chrome stay visible (Option B).
- Q: Can the user select a custom investigation time window in v1? → A: Yes — UI time-range control; default = full evidence collection window; changing range or Refresh rebuilds InvestigationState for that window.
- Q: Should a selected time window include overlap so related edge signals are not missed? → A: Yes — apply a configurable context pad (default ±60 minutes) beyond the selected focus window for ingest/correlation; clamp to the evidence collection bounds; label context-pad evidence as outside the selected focus; when the focus is already the full collection range, pad is a no-op.

### Post-Implementation Refinements (Synced 2026-12-16)

- **Five workspace tabs (Brief owns Chronology)**: The primary evidence stage presents **Brief**, **Blast**, **Provenance**, **ATT&CK**, and **Gaps** (a separate redundant Timeline tab was folded into **Attack Brief**, which provides a board-ready situation lead, chronology spine, selected-step inline SIEM events, and step-scoped Blast/ATT&CK/Gap context).
- **Header context & date formatting**: The workspace header holds the investigation selector and source legend. Focus window controls remain available with AM/PM timestamps. The side rail is used for building, error, and empty notes.
- **Role-based Brief narrative**: Timeline entries carry both a technical `summary` and a deterministic, non-LLM `executive_summary` derived from the same cited facts; CISO compact density defaults to executive wording while SOC analysts see full technical summaries and denser inline SIEM fields.
- **Source color coding & inline master-detail**: Brief chronology, Blast, and ATT&CK use consistent master-detail layouts (selectable spine + chronological resolved SIEM events inline) with per-source color badges (`endpoint`, `auth`, `network`, `cloud_storage`) and a shared stage source legend.
- **Chat deep-links & floating citation detail**: Chat answers steer the stage via `panel_focus`, optional `focus_target` (`technique` | `host` | `account`), and chronology step selection (for timeline answers), plus clickable inline panel links and View buttons (supporting multiple View actions on compound questions). Clicking any event citation chip opens a compact floating overlay (`POST /investigations/citations/resolve`) showing resolved event fields without shifting workspace layout; decorative event chips are hidden on panel-steer replies (`ATT&CK`, `Gaps`, `Blast`).
- **Cyclic ReAct chat graph & stricter fail-closed verifier**: `agents/graph.py` binds four read-only MCP tools (`search_events`, `get_event`, `lookup_attack_technique`, `get_graph_slice`) to Claude Sonnet (`us.anthropic.claude-sonnet-4-6`) in a bounded ReAct loop (`MAX_TOOL_ROUNDS=4`). High-level questions answer from the frozen dossier without tools. `guardrails/citations.py` verifies both structured `citations` and inline `EVT-*` and mapped `T####(.###)` references in assistant prose, allowing 1 silent self-correction retry before failing closed with HTTP `422`. Invented `ALT-*` IDs fail closed.

### Post-Implementation Refinements (Synced 2026-12-23)

- **Two-phase pipeline**: Investigation builds run `ingest_sanitize → parse_normalize → correlate → blast_gaps → enrich_attack → synthesize_dossier → verify_dossier → persist`. Chat runs `hydrate → route → [retrieve if drill-down] → synthesise → verify`. Event IDs, citations, phases, and Sigma technique IDs stay deterministic.
- **Concise, question-specific chat**: After citation verification, chat returns a short cited answer and panel links. Timeline walkthrough, initial access, exfiltration, containment, and overview questions receive distinct answers. Detail remains in Brief, Blast, ATT&CK, and Gaps.
- **Header chrome**: The investigation selector and source legend sit in the workspace header so the evidence stage rises. The side rail is reserved for building, error, and empty notes.
- **LangSmith runtime**: Tracing starts only when a key is present and tracing is enabled. The client uses the configured regional `LANGSMITH_ENDPOINT`. `GET /health` reports `langsmith` as `enabled` or `disabled`. Traces include `user_id`, `role`, and `template_id`/`version`, and redact `note`, secrets, and golden paths.
- **Auto-enrichment status**: Coverage gaps remain first-class. Spec US6 / FR-015 still require fixture-backed auto-enrichment and a user notice; that path is not currently wired in the live investigation build.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Reconstruct a cited attack timeline (Priority: P1)

A SOC analyst signs in, opens the active investigation for the loaded SIEM evidence window, and obtains a chronological attack timeline that identifies initial access, privilege escalation, lateral movement, and potential exfiltration **when supported by evidence**. Every timeline step shows supporting event identifiers, source type, and time. Where evidence is missing, the product states that clearly instead of inventing a step.

**Why this priority**: Without a trustworthy timeline, no other investigation capability delivers the core value (replacing hours of manual correlation before leadership can act).

**Independent Test**: Using only the primary SIEM evidence pack, an analyst can produce and review a cited timeline covering the main intrusion path and see explicit gaps where logs are absent.

**Acceptance Scenarios**:

1. **Given** an authenticated SOC analyst and loaded multi-source SIEM evidence, **When** they open the investigation (or refresh) for the selected time window and then view the attack timeline, **Then** they see ordered phases (at least initial access through later stages as evidenced) with each claim citing event ID, source type, and timestamp.
2. **Given** a timeline claim that cannot be fully corroborated (e.g. suspected exfiltration without matching egress evidence), **When** the timeline is shown, **Then** the product labels uncertainty or “cannot confirm” rather than asserting the claim as fact.
3. **Given** the same evidence, **When** the analyst inspects a timeline step, **Then** they can navigate to the cited underlying events.

---

### User Story 2 - Show finding provenance (Priority: P1)

An analyst sees findings discovered by correlating the SIEM events. Each finding is marked as raised by a source system, found by investigation, or both. The original assignment pack has no source alerts, so findings from that pack use investigation origin. Separate incidents in the evidence are not collapsed into one story without linking evidence.

**Why this priority**: Provenance is required for SOC credibility; distinct incidents must not be merged.

**Independent Test**: On `siem_logs.json`, findings show investigation origin, and the investigation stays a single `main` incident.

**Acceptance Scenarios**:

1. **Given** the original `siem_logs.json` pack, **When** the investigation view loads, **Then** findings are labeled investigation origin and no source alert is fabricated.
2. **Given** multiple distinct incident patterns in the window, **When** results are shown, **Then** they remain separate unless cited evidence links them.
3. **Given** multiple incidents in the evidence window, **When** the user opens the workspace, **Then** they see an incident list/picker with the main/highest-severity incident selected by default, and chat plus dashboard panels show only that incident’s findings (with the active incident clearly labeled); the user can switch incidents via the picker.

---

### User Story 3 - Map behaviours to ATT&CK and assess blast radius (Priority: P2)

An analyst reviews which ATT&CK techniques apply to observed behaviours (technique ID and name) and which hosts and accounts are in the blast radius, including flagged gaps that limit confidence.

**Why this priority**: Leadership and IR need scope and technique language; builds on a stable timeline and provenance.

**Independent Test**: From a completed investigation view, a user can list mapped techniques with IDs/names and a blast-radius list of hosts and accounts with gap notes—without editing evidence.

**Acceptance Scenarios**:

1. **Given** evidenced attacker behaviours, **When** ATT&CK mapping is viewed, **Then** each mapped item shows technique ID and name and whether it is directly evidenced or inferred.
2. **Given** correlated activity across hosts and accounts, **When** blast radius is viewed, **Then** involved hosts and accounts are listed with citations.
3. **Given** missing log coverage (e.g. no email channel in the pack), **When** gaps are viewed, **Then** those limits are listed explicitly.

---

### User Story 4 - Ask investigation questions by role (Priority: P2)

SOC analyst and CISO users sign in and ask natural-language questions (including the standard investigation question set) in a chat panel beside the situational dashboard. Answers stay consistent on facts and citations across roles but change emphasis (investigative/operational detail for the analyst, including near-term containment guidance when asked; executive summary for the CISO). Chat responses are concise; detailed situation awareness lives in the visual panels. Users can sign out.

**Why this priority**: The product brief targets SOC analyst and CISO consumers of the same investigation; role-appropriate narrative is required without forking the truth.

**Independent Test**: Sign in as each of the two seeded roles, ask the same factual question, confirm citations and entities match while tone/structure differs; as analyst, ask a containment question and receive operational next steps; sign out ends access.

**Acceptance Scenarios**:

1. **Given** valid credentials for a seeded role (`soc_analyst` or `ciso`), **When** the user signs in, **Then** they reach the investigation workspace and see their display name and role.
2. **Given** an authenticated user, **When** they ask a standard investigation question (e.g. initial access vector, compromised accounts, exfiltration evidence, board summary, next containment actions), **Then** they receive a concise cited answer in chat and the relevant dashboard panel is focused or updated when applicable.
3. **Given** the same investigation state, **When** a CISO vs SOC analyst asks for a summary, **Then** factual entities and citations match while length and emphasis differ.
4. **Given** an authenticated SOC analyst, **When** they ask what to do in the next two hours to contain the incident, **Then** they receive cited, operational next steps (no separate incident-responder role required).
5. **Given** an authenticated session, **When** the user signs out, **Then** investigation content is no longer accessible until sign-in.
6. **Given** two different standard questions (for example timeline walkthrough vs initial access vs exfiltration), **When** the user asks them in chat, **Then** each answer is concise, cited, and specific to that question rather than repeating one overview.

---

### User Story 5 - Situational dashboard with visual panels (Priority: P2)

After sign-in, the user works in a clean investigation workspace: chat plus a small set of visual panels that render the same verified investigation state. Panels help the user understand the situation faster than chat text alone. Layout stays uncluttered, easy to navigate, and shows only information needed for the user’s role. Panels share one visual theme and can be maximized for focused reading.

**Why this priority**: Timeline, scope, and gaps are easier to trust and brief when seen spatially; reduces cognitive load during incident review.

**Independent Test**: With investigation results available, a user can view all five v1 panels, maximize one to full focus and restore it, click a panel item to see citations, and confirm the layout does not require horizontal hunting across unrelated widgets.

**Acceptance Scenarios**:

1. **Given** an authenticated user with investigation results and an active incident selected, **When** they open the workspace, **Then** they see a time-window control (defaulting to the full evidence collection range, with context-pad policy visible when the focus is narrower), an investigation/incident picker and source legend in the header, plus chat plus these visual panels (and no other primary situation widgets in v1): attack timeline; blast-radius (hosts and accounts); ATT&CK techniques; coverage gaps — all scoped to the active incident and effective query window (focus ± context pad).
2. **Given** any of those panels, **When** the user maximizes it, **Then** that panel expands to fill the dashboard region while chat and primary chrome (including sign-out) remain visible, and the user can restore the normal multi-panel layout without losing investigation context.
3. **Given** a timeline step, blast-radius item, technique, or gap, **When** the user selects it, **Then** they can inspect supporting citations (event ID, source type, timestamp) without leaving the investigation flow.
4. **Given** SOC analyst vs CISO, **When** they use the workspace, **Then** panels show the same underlying facts while default emphasis and density match the role (CISO sees less detail by default; analyst sees more investigative detail).
5. **Given** a chat question about timeline, blast radius, techniques, or gaps, **When** the answer is returned, **Then** the corresponding panel is highlighted or brought into focus rather than relying on a long chat-only dump of the same content.

---

### User Story 6 - Auto-enrich gaps and tell the user (Priority: P3)

When the investigation detects a coverage gap, the system automatically requests additional evidence from the SIEM/evidence service (fixture-backed in v1), re-correlates if new events arrive, and **informs the user** that the agent did extra work to pull missing details and finalize the investigation. Returned events may strengthen conclusions or still leave a “cannot confirm.” How upstream systems feed the SIEM is outside this product.

**Why this priority**: Improves completeness after the core reconstruction works without making the user drive enrichment; transparency keeps trust.

**Independent Test**: On a known gap scenario, observe automatic enrichment, a user-visible notice about the extra agent work, either updated citations or unchanged “cannot confirm,” and an audit/trace of the enrichment call.

**Acceptance Scenarios**:

1. **Given** a flagged gap (e.g. unconfirmed exfiltration) during build/refresh, **When** enrichment runs automatically, **Then** the product either incorporates newly returned events with citations or restates that confirmation is still not possible.
2. **Given** enrichment ran (success or empty), **When** the user views the workspace or chat, **Then** they see a clear notice that the agent performed extra work to pull missing details and finalize the investigation.
3. **Given** enrichment returns no usable events, **When** the user reviews the claim, **Then** the product does not invent supporting evidence.

---

### User Story 7 - Quality gate for investigation correctness (Priority: P2)

Before a change is released, the team runs an evaluation against a golden expected-outcome pack for the original `siem_logs.json` investigation, including origins, citations, and role-aware answer expectations for the standard questions.

**Why this priority**: Prevents silent regressions in a high-trust domain; required for safe iteration.

**Independent Test**: Run the single evaluation command on the current build and observe pass/fail against the golden pack without using evaluation labels inside the live investigation path.

**Acceptance Scenarios**:

1. **Given** the golden evaluation pack, **When** evaluation is run after a successful build of investigation behaviour, **Then** reconstruction, origins, and citation checks pass for the original pack.
2. **Given** a change that invents event IDs, **When** evaluation is run, **Then** the run fails.

---

### Edge Cases

- Evidence pack contains noise and shuffled order; product must not require manual pre-sorting by the user.
- Truncated or incomplete fields (e.g. partial command lines) limit certainty — product must not over-claim.
- User asks about a log source absent from the pack (e.g. email) — product explains the gap.
- Unauthenticated access to investigation views or answers is denied.
- Invalid credentials show a clear failure without revealing whether the username exists beyond normal practice.
- Enrichment timeout or empty result does not block viewing the existing cited timeline or dashboard panels.
- Concurrent sessions for different users must not leak another user’s session content.
- Maximized panel view fills the dashboard region only (not a full-screen overlay that hides chat); it must remain readable on a standard laptop viewport without overlapping critical controls (sign-out, chat input).
- Empty investigation state (before results exist) shows calm empty states, not broken panel layouts.
- If the selected time window contains no events (or no incidents), show an empty state and do not invent findings; user can widen the window or Refresh.
- If the focus window is narrow but context pad pulls in edge events, those events MAY support correlation and MUST be labeled as context (outside selected focus), not presented as if the user selected them.
- While the initial build or Refresh is running, the workspace shows a clear in-progress state; chat may wait or explain that results are not ready yet rather than inventing answers.
- Users must not be forced to scroll through dense raw log dumps in a panel; detail is progressive (summary → citation drill-down).

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Users MUST be able to sign in and sign out; unauthenticated users MUST NOT access investigation timeline, findings, or answers.
- **FR-002**: System MUST provide seeded accounts for exactly two roles in v1: SOC analyst and CISO.
- **FR-003**: System MUST ingest multi-source SIEM evidence (endpoint, authentication, network, cloud storage).
- **FR-004**: System MUST NOT modify the authoritative evidence files; investigation MUST strip developer annotation fields so they never influence correlation or answers.
- **FR-005**: System MUST correlate across source types and produce a chronological attack timeline covering evidenced initial access, privilege escalation, lateral movement, and potential exfiltration.
- **FR-005a**: Cited investigation results MUST be built when the user opens the investigation (or explicitly refreshes), including automatic gap enrichment per FR-015 when needed, then cached for the session until the user refreshes, changes the time window, or enrichment successfully adds evidence that requires re-correlation. The system MUST NOT rebuild on every chat message or on a background timer in v1.
- **FR-005b**: The workspace MUST let the user select an investigation **focus** time window (start/end). Default MUST be the full evidence collection window from the loaded pack metadata. Changing the focus window MUST trigger a rebuild (equivalent to Refresh for the new range).
- **FR-005c**: Builds MUST ingest events in an **effective query window** = focus window expanded by a configurable **context pad** on both sides (v1 default: ±60 minutes), clamped to the evidence collection bounds. When focus already equals the full collection window, the pad MUST NOT expand past those bounds (no-op). Context-pad-only evidence MUST be labeled as outside the selected focus when shown in panels, citations, or chat. The UI MUST surface that a context pad is applied when the focus is narrower than the collection window (pad duration visible or expandable).
- **FR-006**: System MUST map evidenced behaviours to ATT&CK techniques with technique ID and name, distinguishing directly evidenced vs inferred mappings.
- **FR-007**: System MUST identify blast-radius hosts and accounts with citations and MUST surface coverage gaps and uncertainty.
- **FR-008**: Every user-visible factual claim MUST cite supporting event identifiers with source type and timestamp; unverifiable claims MUST fail closed or be stated as unconfirmed.
- **FR-009**: System MUST cite log events for investigation claims and MUST NOT fabricate source alerts.
- **FR-010**: System MUST label each finding origin as source-system, investigation, or both. The original assignment pack has no source alerts, so findings from that pack use investigation origin.
- **FR-011**: System MUST keep distinct incidents separate unless cited evidence links them.
- **FR-011a**: When multiple incidents exist in the evidence window, the workspace MUST provide an incident picker; exactly one incident is active at a time; chat answers and dashboard panels MUST be scoped to the active incident and MUST display which incident is active.
- **FR-011b**: On first open of a session, the active incident MUST default to the main/highest-severity incident (the primary multi-stage intrusion when present); the user MAY switch to other incidents via the picker.
- **FR-012**: System MUST answer each of the ten standard investigation questions in Appendix A with citations (event ID, source type, timestamp as applicable). Answers MUST be concise, and distinct questions MUST receive distinct answers.
- **FR-012a**: Acceptance and golden evaluation MUST include test scenarios that run all ten Appendix A questions for each v1 role (`soc_analyst` and `ciso`) and record pass/fail on citation validity and factual consistency across roles.
- **FR-013**: System MUST adapt answer emphasis by authenticated role without changing underlying findings, citations, or origins.
- **FR-014**: System MUST expose an inspectable two-phase workflow: investigation build (`ingest_sanitize → parse_normalize → correlate → blast_gaps → enrich_attack → synthesize_dossier → verify_dossier → persist`) and chat Q&A (`hydrate → route → [retrieve if drill-down] → synthesise → verify`), including tool use and a verification pass before user-visible answers.
- **FR-015**: When coverage gaps are detected during investigation build/refresh, the system MUST automatically request additional evidence from the SIEM/evidence service (v1 MAY use fixture-backed responses), re-correlate if new events are returned, and MUST show the user a clear notice that the agent did extra work to pull missing details and finalize the investigation. Empty enrichment results MUST NOT invent evidence; “cannot confirm” remains allowed.
- **FR-016**: System MUST record investigation and chat runs in an operator-reviewable trace (inputs, steps, tool calls, outputs) without leaking annotation fields, golden answers, or secrets. Tracing MUST use the configured regional observability endpoint and MUST stay off when no tracing key is configured.
- **FR-017**: System MUST provide a golden evaluation pack and a single command that scores investigation outputs against it; evaluation data MUST NOT be readable by the live investigation path.
- **FR-018**: Effectiveness claims (e.g. time saved vs manual investigation) MUST be backed by measured metrics against the documented baseline of 6–8 hours senior-analyst manual correlation before a timeline exists.
- **FR-019**: The investigation workspace MUST combine a chat panel with a situational dashboard of reusable visual panels that share a single consistent visual theme.
- **FR-020**: v1 dashboard MUST include exactly these primary panels: Attack Brief (owning attack chronology + situation lead + step-scoped context); blast-radius (hosts and accounts); ATT&CK technique list; coverage gaps — and MUST NOT clutter the primary view with additional situation widgets.
- **FR-021**: Dashboard panels MUST render the same verified investigation state used for chat answers (not a separate unverified narrative).
- **FR-022**: Users MUST be able to maximize any primary panel so it expands into the dashboard region (chat and primary chrome remain visible), then restore the normal multi-panel layout without losing context.
- **FR-023**: Layout MUST be clean and easy to navigate: clear hierarchy, minimal competing elements, and only information necessary for the authenticated role by default (progressive disclosure for detail). The investigation selector and source legend MUST remain visible in the workspace header.
- **FR-024**: Selecting an item or citation in a panel or chat MUST expose resolved event details (without disrupting workspace layout); chat MUST focus the relevant panel — and deep-link a specific chronology phase, ATT&CK technique, or blast host/account when the answer is scoped to one — when the user asks about that topic.

### Key Entities

- **Investigation**: A working session over a fixed evidence window for an organisation incident reference.
- **Incident (case)**: A distinct correlated attack or scenario within the evidence window; the user selects one active incident via a picker; chat and panels are scoped to that selection.
- **Evidence event**: A telemetry record with identifier, source type, timestamp, and type-specific fields.
- **Finding**: A correlated conclusion with origin, confidence, citations, and optional ATT&CK mapping.
- **Timeline entry**: An ordered investigation step with phase, narrative, and citations.
- **Blast-radius item**: A host or account involved, with citations.
- **Coverage gap**: A stated limitation in log coverage or corroboration.
- **User account**: Authenticated identity bound to a role.
- **Standard question**: One of the agreed investigation questions used for acceptance and evaluation.
- **Visual panel**: A dashboard view bound to verified investigation data (timeline, blast radius, provenance, ATT&CK, or gaps).
- **Workspace layout**: The arranged chat + panel presentation, including normal and maximized panel modes.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: An authenticated SOC analyst can obtain a cited attack timeline for the primary evidence pack in under 5 minutes of wall-clock time on a warm system (excluding first-time environment cold start).
- **SC-002**: For the original evidence pack, evaluation shows zero invented event identifiers in user-visible answers.
- **SC-003**: At least 9 of the 10 Appendix A questions return a cited answer on first attempt for each role (SOC analyst and CISO), with factual entities consistent across roles; the evaluation harness MUST execute all ten questions as required test scenarios (FR-012a).
- **SC-004**: Users can complete sign-in, ask one investigation question, and sign out in under 2 minutes without training beyond a short role credential tip.
- **SC-005**: Measured time-to-first-cited-timeline and time to complete the standard question set are recorded and compared to the 6–8 hour manual baseline; published savings figures use only those measurements.
- **SC-006**: In gap scenarios (including unconfirmed exfiltration), the product states non-confirmation rather than asserting unproven data movement in 100% of evaluated cases.
- **SC-007**: Distinct scenarios in the evidence window remain separately identifiable in outputs in 100% of golden evaluation cases.
- **SC-008**: In moderated usability checks with target roles, at least 4 of 5 participants can locate timeline, blast radius, and gaps within 30 seconds of first landing on a populated workspace without coaching.
- **SC-009**: Users can maximize and restore any primary panel in under 5 seconds per action without losing the active investigation context.

## Assumptions

- v1 operates on the in-repo synthetic Meridian Health Partners SIEM evidence pack; live customer SIEM connectors are out of scope.
- How a SIEM collects from endpoint, identity, network, email, and cloud platforms is out of scope; only querying an evidence/SIEM-shaped service (fixture-backed in v1) is in scope.
- Email and other absent channels are represented as coverage gaps, not as connected systems.
- Seeded password accounts are acceptable for v1; enterprise SSO arrives later via a replaceable auth boundary.
- v1 user roles are only SOC analyst and CISO; near-term containment / IR-style questions are answered for the analyst role.
- Project constitution and engineering standards constrain delivery quality, security handling of evidence, and NFR priority (accuracy → cost → latency).
- “Standard investigation question set” means the ten queries in Appendix A (verbatim from the assignment brief).
- Golden expected outcomes are authored offline from developer annotations and scenario IDs; those annotations are never available to the live investigation path.
- Testing Appendix A is mandatory for release quality (not optional manual spot-checks).
- Technology choices (web stack, agent runtime, cloud host) are governed by the project constitution and will be detailed in the implementation plan — not in this specification’s success criteria.
- Visual panels are a fixed v1 set driven by structured investigation results; the product does not invent arbitrary one-off layouts per chat turn.
- UI component library and theming approach are plan-level decisions; this spec requires consistency, clarity, maximize/restore, and role-appropriate density only.

## Appendix A — Standard investigation questions (mandatory test scenarios)

These questions MUST be answered by the product and MUST be exercised as automated (or harness-driven) test scenarios per **FR-012** and **FR-012a**.

1. Walk me through the full attack timeline from initial access to last observed activity.
2. What was the initial access vector and what evidence supports that conclusion?
3. Which MITRE ATT&CK techniques did the attacker use? List them with technique IDs.
4. Which user accounts were compromised or used by the attacker?
5. Which internal hosts did the attacker move to after the initial foothold?
6. Is there evidence of data exfiltration? If so, what was accessed and when?
7. What is the blast radius — list every affected host and account.
8. Where are the gaps in our log coverage that limit your confidence in this reconstruction?
9. Give me a 3-sentence executive summary suitable for a board briefing.
10. What should the incident response team do in the next 2 hours to contain this?
