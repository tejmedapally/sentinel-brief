/**
 * API DTO types aligned with contracts/api-openapi.yaml
 * (+ investigation-state.schema.json for InvestigationState shape).
 */

export type {
  AuthSession,
  LoginRequest,
  UserProfile,
  UserRole,
} from '../../core/auth/auth.models';

export interface Citation {
  ref_type: 'event';
  ref_id: string;
  source_type?: string;
  timestamp: string;
}

export interface EvidenceEventDto {
  event_id: string;
  source_type: string;
  timestamp: string;
  event_name: string;
  raw_fields?: Record<string, unknown>;
  canonical?: Record<string, unknown>;
}

export interface ResolvedCitationDto {
  found: boolean;
  citation: Citation;
  event: EvidenceEventDto | null;
}

export interface DetectionDto {
  event_id: string;
  detector: 'sigmahq' | 'custom' | 'outlier';
  rule_id: string;
  title: string;
  level: string;
  technique_id?: string | null;
  author?: string | null;
  seed: boolean;
  score?: number | null;
  reasons: string[];
  outlier_status?: 'corroborated' | 'demoted' | null;
}

export interface EventLookupDto {
  event: EvidenceEventDto;
  in_incident: boolean;
  phase: string | null;
  detections: DetectionDto[];
}

export type LogStatus = 'linked' | 'flagged' | 'clear';

export interface LogEventDto {
  event_id: string;
  timestamp: string;
  source_type: string;
  event_name: string;
  host: string;
  account: string;
  detail: string;
  status: LogStatus;
  phase: string | null;
  search: string;
}

export interface LogListDto {
  events: LogEventDto[];
  counts: { total: number; linked: number; flagged: number; clear: number };
}

export interface ExfiltrationDto {
  status: 'confirmed' | 'logged_uncorroborated' | 'not_observed';
  reason: string;
  citations: Citation[];
}

export type PanelFocus =
  | 'timeline'
  | 'blast_radius'
  | 'attack'
  | 'gaps'
  | null;

export interface ChatRequest {
  message: string;
  incident_id?: string;
  pack_name?: string;
}

export interface WorkflowTraceStep {
  node: string;
  tools?: string[];
  detail?: string;
  counts?: Record<string, number>;
}

export interface FocusTarget {
  kind: 'technique' | 'host' | 'account';
  id: string;
}

export interface ChatResponse {
  message: string;
  incident_id: string;
  citations: Citation[];
  panel_focus?: PanelFocus;
  focus_target?: FocusTarget | null;
  role: 'soc_analyst' | 'ciso';
  template_id: string;
  template_version: string;
  workflow_trace?: WorkflowTraceStep[];
}

export interface BuildInvestigationRequest {
  pack_name?: string;
}

export interface InvestigationSummary {
  pack_name: string;
  label: string;
  incident_ref?: string | null;
  collection_window_start?: string | null;
  collection_window_end?: string | null;
}

export interface AttackTechniqueRef {
  technique_id: string;
  name: string;
  evidencing: 'direct' | 'inferred';
}

export interface FindingDto {
  finding_id: string;
  title: string;
  summary?: string;
  origin: 'source_system' | 'investigation' | 'both';
  confidence: 'confirmed' | 'likely' | 'possible';
  confidence_reason: string;
  citations: Citation[];
  attack_techniques?: AttackTechniqueRef[];
}

export interface TimelineEntryDto {
  order: number;
  phase: string;
  summary: string;
  /** Board-oriented narrative from the same cited facts (CISO compact). */
  executive_summary?: string;
  citations: Citation[];
  incident_id?: string;
}

export interface BlastRadiusItemDto {
  kind: 'host' | 'account';
  value: string;
  incident_id?: string;
  citations: Citation[];
}

export interface CoverageGapDto {
  gap_id: string;
  description: string;
  limits_confidence_for?: string[];
}

export interface OverviewPointDto {
  title: string;
  detail: string;
  citations: Citation[];
}

export interface IncidentOverviewDto {
  severity: 'critical' | 'high' | 'medium' | 'low';
  severity_reasons: OverviewPointDto[];
  headline: string;
  events_total: number;
  events_linked: number;
  events_flagged_unlinked: number;
  sources: { source_type: string; total: number; linked: number }[];
  first_seen: string;
  last_seen: string;
  data_uploaded?: string | null;
  actions: OverviewPointDto[];
  decisions: OverviewPointDto[];
  open_questions: OverviewPointDto[];
}

export interface IncidentDto {
  incident_id: string;
  title: string;
  severity_rank: number;
  is_default_candidate?: boolean;
  summary?: string;
  findings?: FindingDto[];
  finding_ids?: string[];
  timeline: TimelineEntryDto[];
  blast_radius?: BlastRadiusItemDto[];
  gaps?: CoverageGapDto[];
  exfiltration?: ExfiltrationDto | null;
  overview?: IncidentOverviewDto | null;
}

export interface InvestigationState {
  investigation_id: string;
  window_start: string;
  window_end: string;
  evidence_hash: string;
  built_at: string;
  active_incident_id?: string | null;
  attack_catalogue_version: string;
  detections?: DetectionDto[];
  incidents: IncidentDto[];
  workflow_trace?: WorkflowTraceStep[];
}
