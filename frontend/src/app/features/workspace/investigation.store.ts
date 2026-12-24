import { Injectable, computed, inject, signal } from '@angular/core';
import { catchError, of, tap } from 'rxjs';

import {
  InvestigationsApi,
  type BlastRadiusItemDto,
  type BuildInvestigationRequest,
  type Citation,
  type CoverageGapDto,
  type FindingDto,
  type InvestigationState,
  type InvestigationSummary,
  type PanelFocus,
  type TimelineEntryDto,
  type WorkflowTraceStep,
} from '../../shared/api';

/** Deep-link a citation into Brief chronology (highlight event, no popup). */
export interface CitationFocusTarget {
  refType: string;
  refId: string;
  timelineOrder: number | null;
  epoch: number;
}

/** Deep-link ATT&CK technique or Blast host/account from chat. */
export interface EntityFocusTarget {
  kind: 'technique' | 'host' | 'account';
  id: string;
  epoch: number;
}

export type InvestigationStatus = 'idle' | 'building' | 'ready' | 'empty' | 'error';
export type DashboardPanelId = Exclude<PanelFocus, null>;
/** Stage tabs: Brief owns chronology; Timeline tab removed as redundant. */
export type EvidenceStageTab = 'brief' | 'blast_radius' | 'attack' | 'gaps';

export type BriefSectionId = 'chronology' | 'scope' | 'gaps';

export function briefSectionForFocus(focus: PanelFocus): BriefSectionId | null {
  switch (focus) {
    case 'timeline':
      return 'chronology';
    case 'blast_radius':
      return 'scope';
    case 'gaps':
      return 'gaps';
    case 'attack':
      // ATT&CK has its own tab; Brief still highlights chronology techniques.
      return 'chronology';
    default:
      return null;
  }
}

/** Label for chat → dashboard navigation actions. */
export function panelNavLabel(focus: PanelFocus): string | null {
  switch (focus) {
    case 'timeline':
      return 'View chronology';
    case 'blast_radius':
      return 'View blast radius';
    case 'attack':
      return 'View ATT&CK';
    case 'gaps':
      return 'View gaps';
    default:
      return null;
  }
}

/** Evidence tab to open for a chat panel_focus value. */
export function evidenceTabForFocus(focus: PanelFocus): EvidenceStageTab | null {
  switch (focus) {
    case 'timeline':
      return 'brief';
    case 'blast_radius':
      return 'blast_radius';
    case 'attack':
      return 'attack';
    case 'gaps':
      return 'gaps';
    default:
      return null;
  }
}

@Injectable({ providedIn: 'root' })
export class InvestigationStore {
  private readonly api = inject(InvestigationsApi);

  private readonly stateSignal = signal<InvestigationState | null>(null);
  private readonly statusSignal = signal<InvestigationStatus>('idle');
  private readonly errorSignal = signal<string | null>(null);
  private readonly panelFocusSignal = signal<PanelFocus>(null);
  private readonly chatFocusEpochSignal = signal(0);
  private readonly citationFocusSignal = signal<CitationFocusTarget | null>(
    null,
  );
  private readonly entityFocusSignal = signal<EntityFocusTarget | null>(null);
  private readonly maximizedPanelSignal = signal<EvidenceStageTab | null>(null);
  private readonly availableSignal = signal<InvestigationSummary[]>([]);
  private readonly selectedPackSignal = signal<string | null>(null);
  private readonly packEpochSignal = signal(0);
  private readonly buildTraceSignal = signal<WorkflowTraceStep[]>([]);
  private readonly chatTraceSignal = signal<WorkflowTraceStep[]>([]);

  readonly state = this.stateSignal.asReadonly();
  readonly status = this.statusSignal.asReadonly();
  readonly error = this.errorSignal.asReadonly();
  readonly panelFocus = this.panelFocusSignal.asReadonly();
  /** Increments when chat drives panel focus (vs manual tab selection). */
  readonly chatFocusEpoch = this.chatFocusEpochSignal.asReadonly();
  readonly citationFocus = this.citationFocusSignal.asReadonly();
  readonly entityFocus = this.entityFocusSignal.asReadonly();
  readonly maximizedPanel = this.maximizedPanelSignal.asReadonly();
  readonly available = this.availableSignal.asReadonly();
  readonly selectedPack = this.selectedPackSignal.asReadonly();
  readonly packEpoch = this.packEpochSignal.asReadonly();
  readonly buildTrace = this.buildTraceSignal.asReadonly();
  readonly chatTrace = this.chatTraceSignal.asReadonly();

  readonly buildTraceLabel = computed(() =>
    this.buildTraceSignal()
      .map((s) => s.node)
      .join(' → '),
  );
  readonly chatTraceLabel = computed(() =>
    this.chatTraceSignal()
      .map((s) => s.node)
      .join(' → '),
  );

  readonly activeIncident = computed(() => {
    const s = this.stateSignal();
    if (!s?.incidents?.length) {
      return null;
    }
    const id = s.active_incident_id ?? s.incidents[0]?.incident_id;
    return s.incidents.find((i) => i.incident_id === id) ?? s.incidents[0] ?? null;
  });

  readonly timeline = computed<TimelineEntryDto[]>(() => {
    return this.activeIncident()?.timeline ?? [];
  });

  readonly findings = computed<FindingDto[]>(() => {
    return this.activeIncident()?.findings ?? [];
  });

  readonly blastRadius = computed<BlastRadiusItemDto[]>(() => {
    return this.activeIncident()?.blast_radius ?? [];
  });

  readonly gaps = computed<CoverageGapDto[]>(() => {
    return this.activeIncident()?.gaps ?? [];
  });

  openOrBuild(): void {
    this.statusSignal.set('building');
    this.errorSignal.set(null);
    this.api.list().subscribe({
      next: (res) => {
        const packs = res.investigations ?? [];
        this.availableSignal.set(packs);
        const selected =
          this.selectedPackSignal() ??
          packs[0]?.pack_name ??
          null;
        this.selectPackInternal(selected, { reload: true });
      },
      error: (err: unknown) => {
        this.statusSignal.set('error');
        this.errorSignal.set(this.toMessage(err));
      },
    });
  }

  selectPack(packName: string): void {
    if (!packName || packName === this.selectedPackSignal()) {
      return;
    }
    this.clearInvestigationView();
    this.packEpochSignal.update((n) => n + 1);
    this.selectPackInternal(packName, { reload: true });
  }

  build(body: BuildInvestigationRequest = {}): void {
    const packName = body.pack_name ?? this.selectedPackSignal() ?? undefined;
    this.statusSignal.set('building');
    this.errorSignal.set(null);
    this.api.usePack(packName ?? null);
    this.api
      .build(packName ? { pack_name: packName } : {})
      .pipe(
        tap((state) => this.applyState(state)),
        catchError((err: unknown) => {
          this.statusSignal.set('error');
          this.errorSignal.set(this.toMessage(err));
          return of(null);
        }),
      )
      .subscribe();
  }

  refresh(): void {
    this.build();
  }

  setPanelFocus(focus: PanelFocus): void {
    this.panelFocusSignal.set(focus);
  }

  /** Chat answers: focus a panel and notify the stage to prefer Brief sections. */
  setPanelFocusFromChat(focus: PanelFocus): void {
    this.panelFocusSignal.set(focus);
    this.chatFocusEpochSignal.update((n) => n + 1);
  }

  /** Drop chat-driven stage steering (manual tab selection). */
  clearChatPanelFocus(): void {
    this.panelFocusSignal.set(null);
    this.chatFocusEpochSignal.set(0);
    this.entityFocusSignal.set(null);
  }

  /** Open ATT&CK / Blast on a concrete technique, host, or account. */
  focusEntityFromChat(target: {
    kind: 'technique' | 'host' | 'account';
    id: string;
  }): void {
    this.entityFocusSignal.set({
      kind: target.kind,
      id: target.id,
      epoch: (this.entityFocusSignal()?.epoch ?? 0) + 1,
    });
    if (target.kind === 'technique') {
      this.setPanelFocusFromChat('attack');
    } else {
      this.setPanelFocusFromChat('blast_radius');
    }
  }

  /**
   * Open Brief chronology on the phase that owns this citation and highlight it.
   * Falls back to chronology (no phase) when the ref is not on the timeline.
   */
  focusCitationInBrief(cite: Citation): void {
    const refType = cite.ref_type;
    const refId = cite.ref_id;
    const entry =
      this.timeline().find((e) =>
        (e.citations ?? []).some(
          (c) => c.ref_type === refType && c.ref_id === refId,
        ),
      ) ?? null;
    this.focusChronologyStep({
      timelineOrder: entry?.order ?? null,
      refType,
      refId,
    });
  }

  /**
   * Open Brief and select a chronology step (e.g. exfiltration) from chat.
   * Optionally highlight a citation on that step.
   */
  focusChronologyStep(target: {
    timelineOrder: number | null;
    refType?: string;
    refId?: string;
  }): void {
    this.citationFocusSignal.set({
      refType: target.refType ?? 'event',
      refId: target.refId ?? '',
      timelineOrder: target.timelineOrder,
      epoch: (this.citationFocusSignal()?.epoch ?? 0) + 1,
    });
    this.setPanelFocusFromChat('timeline');
  }

  /** Resolve which chronology step owns the first matching chat citation. */
  chronologyOrderForCitation(cite: Citation | null | undefined): number | null {
    if (!cite) {
      return null;
    }
    const entry =
      this.timeline().find((e) =>
        (e.citations ?? []).some(
          (c) => c.ref_type === cite.ref_type && c.ref_id === cite.ref_id,
        ),
      ) ?? null;
    return entry?.order ?? null;
  }

  setChatWorkflowTrace(trace: WorkflowTraceStep[] | undefined): void {
    this.chatTraceSignal.set(trace?.length ? [...trace] : []);
  }

  toggleMaximize(panel: EvidenceStageTab): void {
    this.maximizedPanelSignal.update((cur) => (cur === panel ? null : panel));
  }

  restorePanels(): void {
    this.maximizedPanelSignal.set(null);
  }

  reset(): void {
    this.stateSignal.set(null);
    this.statusSignal.set('idle');
    this.errorSignal.set(null);
    this.panelFocusSignal.set(null);
    this.chatFocusEpochSignal.set(0);
    this.citationFocusSignal.set(null);
    this.entityFocusSignal.set(null);
    this.maximizedPanelSignal.set(null);
    this.availableSignal.set([]);
    this.selectedPackSignal.set(null);
    this.packEpochSignal.set(0);
    this.api.usePack(null);
    this.buildTraceSignal.set([]);
    this.chatTraceSignal.set([]);
  }

  private selectPackInternal(
    packName: string | null,
    options: { reload: boolean },
  ): void {
    this.selectedPackSignal.set(packName);
    this.api.usePack(packName);
    if (!options.reload) {
      return;
    }
    if (!packName) {
      this.statusSignal.set('error');
      this.errorSignal.set('No SIEM investigation packs are available.');
      return;
    }
    this.loadSelected();
  }

  private loadSelected(): void {
    const packName = this.selectedPackSignal();
    this.statusSignal.set('building');
    this.errorSignal.set(null);
    this.api.getState(packName).subscribe({
      next: (state) => {
        if (this.missingAttackEnrichment(state)) {
          this.build();
          return;
        }
        this.applyState(state);
      },
      error: (err: unknown) => {
        this.statusSignal.set('error');
        this.errorSignal.set(this.toMessage(err));
      },
    });
  }

  private clearInvestigationView(): void {
    this.stateSignal.set(null);
    this.panelFocusSignal.set(null);
    this.chatFocusEpochSignal.set(0);
    this.citationFocusSignal.set(null);
    this.entityFocusSignal.set(null);
    this.maximizedPanelSignal.set(null);
    this.buildTraceSignal.set([]);
    this.chatTraceSignal.set([]);
  }

  private applyState(state: InvestigationState): void {
    this.stateSignal.set(state);
    if (state.workflow_trace?.length) {
      this.buildTraceSignal.set([...state.workflow_trace]);
    }
    const active =
      state.incidents.find((i) => i.incident_id === state.active_incident_id) ??
      state.incidents[0];
    const empty = !state.incidents.length || !active?.timeline?.length;
    this.statusSignal.set(empty ? 'empty' : 'ready');
  }

  private missingAttackEnrichment(state: InvestigationState): boolean {
    const withTimeline = state.incidents.filter((i) => (i.timeline?.length ?? 0) > 0);
    if (!withTimeline.length) {
      return false;
    }
    return withTimeline.every((inc) => {
      const techs = (inc.findings ?? []).some(
        (f) => (f.attack_techniques?.length ?? 0) > 0,
      );
      const blast = (inc.blast_radius?.length ?? 0) > 0;
      return !techs && !blast;
    });
  }

  private toMessage(err: unknown): string {
    if (err && typeof err === 'object' && 'error' in err) {
      const detail = (err as { error?: { detail?: string } }).error?.detail;
      if (detail) {
        return detail;
      }
    }
    return err instanceof Error ? err.message : 'Investigation build failed.';
  }
}
