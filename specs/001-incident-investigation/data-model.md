# Data Model: Incident Investigation Brief

**Synced**: 2026-12-16 (aligned with `backend/src/sentinel_brief/models/` and `frontend/src/app/shared/api/models.ts`)

## Entities

### UserAccount
| Field | Rules |
|-------|--------|
| user_id | Unique string |
| username | Unique login |
| password_hash | Argon2 (`passlib[argon2]`); never returned by API (`UserPublic` omits it) |
| display_name | Shown in chrome |
| role | Enum: `soc_analyst` \| `ciso` |

### EvidenceEvent
Normalized from SIEM JSON after `note` stripped.

| Field | Rules |
|-------|--------|
| event_id | Unique; must match dataset |
| source_type | `endpoint` \| `auth` \| `network` \| `cloud_storage` |
| timestamp | ISO-8601 UTC |
| event_name | Required |
| raw_fields | Source-specific map (validator rejects `note`) |
| retrieval | `primary` \| `enrichment` |
| in_context_pad | bool (default `false`); `true` when outside focus window but inside query pad |

### SourceAlert
| Field | Rules |
|-------|--------|
| alert_id | Unique; never rewritten |
| scenario_id | Optional nullable string |
| name / severity / timestamp | From source (`timestamp` optional nullable ISO-8601) |
| related_event_ids | List of event IDs; must exist in loaded evidence when referenced |
| source_system | Display string |
| in_context_pad | bool (default `false`); `true` when outside selected focus window |

### Citation
| Field | Rules |
|-------|--------|
| ref_type | `event` \| `alert` |
| ref_id | Must resolve |
| source_type | Optional nullable `SourceType` (populated for events) |
| timestamp | Required ISO-8601 UTC |
| in_context_pad | bool (default `false`) |

### ResolvedCitation *(API DTO — `POST /investigations/citations/resolve`)*
| Field | Rules |
|-------|--------|
| found | bool (`true` when event or alert matched; API returns 404 when `false`) |
| citation | Echoed `Citation` |
| event | Nullable `EvidenceEvent` (populated for `ref_type == event`) |
| alert | Nullable `SourceAlert` (populated for `ref_type == alert`) |

### Finding
| Field | Rules |
|-------|--------|
| finding_id | Stable within investigation build |
| incident_id | FK to Incident |
| title / summary | User-facing (`summary` default `""`) |
| origin | `source_system` \| `investigation` \| `both` |
| confidence | `confirmed` \| `likely` \| `possible` |
| confidence_reason | Required |
| citations | ≥1 for factual findings |
| attack_techniques | List of `{technique_id, name, evidencing: direct\|inferred}` |

### TimelineEntry
| Field | Rules |
|-------|--------|
| incident_id | Required |
| order / phase | `order` ≥ 0; `phase` ∈ ATT&CK Enterprise tactics (`reconnaissance`, `resource_development`, `initial_access`, `execution`, `persistence`, `privilege_escalation`, `defense_evasion`, `credential_access`, `discovery`, `lateral_movement`, `collection`, `exfiltration`, `command_and_control`, `impact`) or `unmapped`. Chronology stays time-ordered by first evidence, not matrix order. |
| summary | Cited technical narrative |
| executive_summary | Board-oriented sentence from the same cited facts (deterministic; no LLM; default `""`) |
| citations | ≥1 |

### BlastRadiusItem
| Field | Rules |
|-------|--------|
| kind | `host` \| `account` |
| value | Hostname or username |
| incident_id | Required |
| citations | ≥1 |

### CoverageGap
| Field | Rules |
|-------|--------|
| gap_id | Stable |
| description | Required |
| limits_confidence_for | Optional list of finding/phase refs (default `[]`) |
| enrichment_attempted | bool (default `false`) |
| enrichment_outcome | `filled` \| `empty` \| `error` \| `not_run` |

### Incident
| Field | Rules |
|-------|--------|
| incident_id | Unique within build |
| title | Display |
| severity_rank | For default picker (higher = default) |
| is_default_candidate | bool (default `false`; main intrusion `true`) |
| summary | Short (default `""`) |
| timeline / findings / finding_ids / alert_ids / blast_radius / gaps | Scoped members |

### InvestigationState
Cached build for a session (scoped to a focus time window + context pad).

| Field | Rules |
|-------|--------|
| investigation_id | Unique |
| window_start / window_end | ISO-8601 UTC; **user focus** (selected or default full collection window) |
| context_pad_minutes | Non-negative int; v1 default `60` (applied before and after focus); `0` disables pad |
| query_start / query_end | Effective ingest bounds = focus ± pad, **clamped** to evidence `collection_window_*` |
| evidence_hash | Hash of primary+enrichment inputs **and** focus + pad + query bounds |
| built_at | ISO time |
| incidents | 0..n (empty effective window allowed → empty state) |
| active_incident_id | Must be in `incidents` when non-empty; default = max `severity_rank` |
| all_alerts *(API key: `alerts`)* | Alerts in **query** window (preserved; each carries `in_context_pad`). Serialized as `alerts` in HTTP responses (`state_to_api_dict`). |
| enrichment_notice | Nullable user-facing string when auto-enrich ran |
| attack_catalogue_version | Required on outputs |
| workflow_trace *(API response extension)* | Optional list of `WorkflowTraceStep` emitted by `investigation_graph` |

### Context-pad labeling
Evidence with timestamp in `[query_start, window_start)` or `(window_end, query_end]` is **`in_context_pad: true`**. It may be used in correlation/citations and MUST be visually labeled as outside the selected focus.

### FocusTarget
Deep-link target returned by chat when an answer is scoped to a single panel detail row (omitted / `null` for generic panel overviews).

| Field | Rules |
|-------|--------|
| kind | `technique` \| `host` \| `account` |
| id | Non-empty technique ID (e.g. `T1059.001`), hostname (e.g. `WKSTN-07`), or username (e.g. `jdavis`) |

### WorkflowTraceStep
Inspectable step metadata returned on `/investigations/build`, `/investigations/state`, and `/chat`.

| Field | Rules |
|-------|--------|
| node | Graph node name (e.g. `ingest_parse`, `correlate`, `enrich_attack`, `enrich_siem`, `persist`, `pack`, `retrieve`, `narrate`, `verify`) |
| tools | Optional list of tool/function names invoked |
| detail | Optional short human-readable status note |
| counts | Optional map of integer metrics (e.g. event/citation counts) |

### ChatTurn
| Field | Rules |
|-------|--------|
| role | `user` \| `assistant` |
| message | Non-empty text |
| incident_id | Active at answer time |
| citations | Verified `Citation[]` on assistant factual claims |
| panel_focus | Optional `PanelFocus` (`timeline` \| `blast_radius` \| `provenance` \| `attack` \| `gaps` \| `null`) |
| focus_target | Optional nullable `FocusTarget` to select a specific ATT&CK technique or Blast host/account |
| template_id / template_version | From role prompt template (`soc_analyst` / `ciso`, currently `v1.1.3`) |

## Relationships

```text
UserAccount --opens--> InvestigationState
InvestigationState --contains--> Incident[]
InvestigationState --preserves--> SourceAlert[]
Incident --has--> Finding[] / TimelineEntry[] / BlastRadiusItem[] / CoverageGap[]
Finding / TimelineEntry / BlastRadiusItem --cites--> EvidenceEvent | SourceAlert
Citation --resolves via /investigations/citations/resolve--> ResolvedCitation
CoverageGap --may_trigger--> enrichment query --> EvidenceEvent(retrieval=enrichment)
ChatTurn --may_focus--> PanelFocus + optional FocusTarget
```

## State transitions

### InvestigationState
`absent` → `building` → `ready` (optional `enriching` nested during build) → `ready`  
`ready` → `building` on Refresh, time-window change, or post-enrichment re-correlate  

### Incident selection
`default_on_open` → user `select(incident_id)` updates `active_incident_id` only (no rebuild required)

## Validation rules (cross-cutting)

1. No `note` field on any runtime entity (`EvidenceEvent` validator enforces fail-closed).  
2. Every user-visible factual claim carries ≥1 resolvable `Citation` (`verify_assistant_citations` enforces fail-closed).  
3. `origin` must be consistent with alert overlap on cited events.  
4. Distinct incidents must not share a merged timeline without linking citations.  
5. Appendix A answers must reference the **active** incident unless the question is explicitly cross-incident (v1: scope to active).
