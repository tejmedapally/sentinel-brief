# Data Model: Incident Investigation Brief

## Entities

### UserAccount
| Field | Rules |
|-------|--------|
| user_id | Unique string |
| username | Unique login |
| password_hash | Argon2/bcrypt; never returned by API |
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
| raw_fields | Source-specific map (no `note`) |
| retrieval | `primary` \| `enrichment` |

### SourceAlert
| Field | Rules |
|-------|--------|
| alert_id | Unique; never rewritten |
| scenario_id | Optional |
| name / severity / timestamp | From source |
| related_event_ids | Must exist in loaded evidence when referenced |
| source_system | Display string |

### Citation
| Field | Rules |
|-------|--------|
| ref_type | `event` \| `alert` |
| ref_id | Must resolve |
| source_type | For events |
| timestamp | Required |

### Finding
| Field | Rules |
|-------|--------|
| finding_id | Stable within investigation build |
| incident_id | FK to Incident |
| title / summary | User-facing |
| origin | `source_system` \| `investigation` \| `both` |
| confidence | `confirmed` \| `likely` \| `possible` |
| confidence_reason | Required |
| citations | ≥1 for factual findings |
| attack_techniques | List of {technique_id, name, evidencing: direct\|inferred} |

### TimelineEntry
| Field | Rules |
|-------|--------|
| incident_id | Required |
| order / phase | phase ∈ initial_access, execution, persistence, privilege_escalation, defense_evasion, credential_access, discovery, lateral_movement, collection, exfiltration, command_and_control, impact, cleanup, other |
| summary | Cited technical narrative |
| executive_summary | Board-oriented sentence from the same cited facts (deterministic; no LLM) |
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
| limits_confidence_for | Optional finding/phase refs |
| enrichment_attempted | bool |
| enrichment_outcome | `filled` \| `empty` \| `error` \| `not_run` |

### Incident
| Field | Rules |
|-------|--------|
| incident_id | Unique within build |
| title | Display |
| severity_rank | For default picker (higher = default) |
| is_default_candidate | Main intrusion true |
| summary | Short |
| finding_ids / timeline / blast / gaps / alert_ids | Scoped members |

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
| active_incident_id | Must be in incidents when incidents non-empty; default = max severity_rank |
| all_alerts | Alerts in **query** window (preserved; each may note `in_context_pad`) |
| enrichment_notice | Nullable user-facing string when auto-enrich ran |
| attack_catalogue_version | Required on outputs |

### Context-pad labeling
Evidence with timestamp in `[query_start, window_start)` or `(window_end, query_end]` is **`in_context_pad: true`**. It may be used in correlation/citations but MUST be visually/ labeled as outside the selected focus.

### ChatTurn
| Field | Rules |
|-------|--------|
| role | user \| assistant |
| message | Text |
| incident_id | Active at answer time |
| citations | On assistant factual claims |
| panel_focus | Optional panel id to highlight |
| template_id / template_version | From role |

## Relationships

```text
UserAccount --opens--> InvestigationState
InvestigationState --contains--> Incident[]
InvestigationState --preserves--> SourceAlert[]
Incident --has--> Finding[] / TimelineEntry[] / BlastRadiusItem[] / CoverageGap[]
Finding / TimelineEntry / BlastRadiusItem --cites--> EvidenceEvent | SourceAlert
CoverageGap --may_trigger--> enrichment query --> EvidenceEvent(retrieval=enrichment)
```

## State transitions

### InvestigationState
`absent` → `building` → `ready` (optional `enriching` nested during build) → `ready`  
`ready` → `building` on Refresh or post-enrichment re-correlate  

### Incident selection
`default_on_open` → user `select(incident_id)` updates `active_incident_id` only (no rebuild required)

## Validation rules (cross-cutting)

1. No `note` field on any runtime entity.  
2. Every user-visible factual claim carries ≥1 resolvable Citation.  
3. `origin` must be consistent with alert overlap on cited events.  
4. Distinct incidents must not share a merged timeline without linking citations.  
5. Appendix A answers must reference the **active** incident unless the question is explicitly cross-incident (v1: scope to active).
