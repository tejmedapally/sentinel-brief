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
  ref_type: 'event' | 'alert';
  ref_id: string;
  source_type?: string;
  timestamp: string;
  in_context_pad?: boolean;
}

export interface EvidenceEventDto {
  event_id: string;
  source_type: string;
  timestamp: string;
  event_name: string;
  raw_fields?: Record<string, unknown>;
  retrieval?: string;
  in_context_pad?: boolean;
}

export interface SourceAlertDtoLite {
  alert_id: string;
  name: string;
  severity: string;
  related_event_ids?: string[];
  scenario_id?: string;
  timestamp?: string;
  source_system?: string;
  in_context_pad?: boolean;
}

export interface ResolvedCitationDto {
  found: boolean;
  citation: Citation;
  event: EvidenceEventDto | null;
  alert: SourceAlertDtoLite | null;
}

export type PanelFocus =
  | 'timeline'
  | 'blast_radius'
  | 'provenance'
  | 'attack'
  | 'gaps'
  | null;

export interface ChatRequest {
  message: string;
  incident_id?: string;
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
  enrichment_notice?: string | null;
  role: 'soc_analyst' | 'ciso';
  template_id: string;
  template_version: string;
  workflow_trace?: WorkflowTraceStep[];
}

export interface BuildInvestigationRequest {
  window_start?: string;
  window_end?: string;
  context_pad_minutes?: number;
}

export interface SourceAlertDto {
  alert_id: string;
  name: string;
  severity: string;
  related_event_ids: string[];
  scenario_id?: string;
  timestamp?: string;
  source_system?: string;
  in_context_pad?: boolean;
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
  enrichment_attempted: boolean;
  enrichment_outcome: 'filled' | 'empty' | 'error' | 'not_run';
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
  alert_ids?: string[];
}

export interface InvestigationState {
  investigation_id: string;
  window_start: string;
  window_end: string;
  context_pad_minutes: number;
  query_start: string;
  query_end: string;
  evidence_hash: string;
  built_at: string;
  active_incident_id?: string | null;
  enrichment_notice?: string | null;
  attack_catalogue_version: string;
  incidents: IncidentDto[];
  alerts: SourceAlertDto[];
  workflow_trace?: WorkflowTraceStep[];
}
