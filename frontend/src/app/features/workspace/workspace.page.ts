import {
  Component,
  computed,
  effect,
  inject,
  OnInit,
  signal,
} from '@angular/core';

import { AuthService } from '../../core/auth';
import type { BuildInvestigationRequest, PanelFocus } from '../../shared/api';
import { formatSbDateShort } from '../../shared/datetime';
import {
  CitationDrawerComponent,
  SourceLegendComponent,
} from '../../shared/ui';
import {
  briefSectionForFocus,
  evidenceTabForFocus,
  type BriefSectionId,
  type EvidenceStageTab,
  InvestigationStore,
} from './investigation.store';
import { ChatPanelComponent } from './chat-panel.component';
import { IncidentPickerComponent } from './incident-picker.component';
import { AttackBriefComponent } from './panels/attack-brief.component';
import { AttackPanelComponent } from './panels/attack-panel.component';
import { BlastPanelComponent } from './panels/blast-panel.component';
import { GapsPanelComponent } from './panels/gaps-panel.component';
import { ProvenancePanelComponent } from './panels/provenance-panel.component';
import { TimeWindowComponent } from './time-window.component';

const EVIDENCE_TABS: { id: EvidenceStageTab; label: string }[] = [
  { id: 'brief', label: 'Brief' },
  { id: 'blast_radius', label: 'Blast' },
  { id: 'provenance', label: 'Provenance' },
  { id: 'attack', label: 'ATT&CK' },
  { id: 'gaps', label: 'Gaps' },
];

@Component({
  selector: 'app-workspace-page',
  imports: [
    ChatPanelComponent,
    IncidentPickerComponent,
    TimeWindowComponent,
    AttackBriefComponent,
    BlastPanelComponent,
    ProvenancePanelComponent,
    AttackPanelComponent,
    GapsPanelComponent,
    SourceLegendComponent,
    CitationDrawerComponent,
  ],
  templateUrl: './workspace.page.html',
  styleUrl: './workspace.page.css',
})
export class WorkspacePage implements OnInit {
  readonly auth = inject(AuthService);
  readonly investigations = inject(InvestigationStore);
  readonly evidenceTabs = EVIDENCE_TABS;

  /** Manual tab when chat is not steering the stage. */
  private readonly manualTab = signal<EvidenceStageTab>('brief');
  /** True while the user is on a dedicated FR panel tab. */
  private readonly inspectingDetail = signal(false);
  readonly focusOpen = signal(false);
  readonly enrichmentOpen = signal(false);
  readonly briefHighlightToken = signal(0);
  readonly briefHighlightSection = signal<BriefSectionId | null>(null);

  /** CISO default: compact density; analyst: full investigative detail (FR-021). */
  readonly compactDensity = computed(
    () => this.auth.user()?.role === 'ciso',
  );

  readonly activeEvidenceTab = computed<EvidenceStageTab>(() => {
    const maximized = this.investigations.maximizedPanel();
    if (maximized) {
      return maximized;
    }
    // Prefer chat/citation navigation immediately (don't wait for the sync effect).
    const focus = this.investigations.panelFocus();
    const fromFocus = evidenceTabForFocus(focus);
    if (fromFocus && this.investigations.chatFocusEpoch() > 0) {
      return fromFocus;
    }
    return this.manualTab();
  });

  readonly focusSummary = computed(() => {
    const state = this.investigations.state();
    if (!state) {
      return 'No focus window yet';
    }
    const start = this.shortTime(state.window_start);
    const end = this.shortTime(state.window_end);
    return `${start} → ${end} · pad ${state.context_pad_minutes}m`;
  });

  readonly briefIncidentTitle = computed(() => {
    const inc = this.investigations.activeIncident();
    return inc?.title ?? 'Active incident';
  });

  readonly briefWindowLabel = computed(() => {
    const state = this.investigations.state();
    if (!state) {
      return null;
    }
    return `${this.shortTime(state.window_start)} → ${this.shortTime(state.window_end)} · pad ${state.context_pad_minutes}m`;
  });

  /** Deduped enrichment gap lines for the rail disclosure. */
  readonly enrichmentItems = computed(() => {
    const notice = this.investigations.state()?.enrichment_notice;
    if (!notice) {
      return [] as string[];
    }
    const stripped = notice.replace(
      /^The investigation agent automatically queried the SIEM for missing details on coverage gaps:\s*/i,
      '',
    );
    const parts = stripped
      .split(/(?=GAP-[A-Z0-9-]+\s*:)/)
      .map((p) => p.trim())
      .filter(Boolean);
    const seen = new Set<string>();
    const out: string[] = [];
    for (const part of parts.length ? parts : [stripped.trim()]) {
      if (!part || seen.has(part)) {
        continue;
      }
      seen.add(part);
      out.push(part);
    }
    return out;
  });

  readonly enrichmentSummary = computed(() => {
    const n = this.enrichmentItems().length;
    if (!n) {
      return '';
    }
    return n === 1 ? '1 enrichment note' : `${n} enrichment notes`;
  });

  constructor() {
    effect(() => {
      const epoch = this.investigations.chatFocusEpoch();
      if (epoch <= 0) {
        return;
      }
      const focus = this.investigations.panelFocus();
      const tab = evidenceTabForFocus(focus);
      if (!tab) {
        this.briefHighlightSection.set(null);
        return;
      }
      this.manualTab.set(tab);
      this.inspectingDetail.set(tab !== 'brief');
      if (tab === 'brief') {
        const section = briefSectionForFocus(focus) ?? 'chronology';
        this.briefHighlightSection.set(section);
        this.briefHighlightToken.update((n) => n + 1);
      } else {
        this.briefHighlightSection.set(null);
      }
    });
  }

  ngOnInit(): void {
    this.investigations.openOrBuild();
  }

  signOut(): void {
    this.auth.logout().subscribe();
  }

  refresh(): void {
    this.investigations.refresh();
  }

  onIncidentChange(incidentId: string): void {
    this.investigations.selectIncident(incidentId);
  }

  onTimeWindow(change: BuildInvestigationRequest): void {
    this.investigations.applyTimeWindow(change);
    this.focusOpen.set(false);
  }

  toggleFocus(): void {
    this.enrichmentOpen.set(false);
    this.focusOpen.update((v) => !v);
  }

  toggleEnrichment(): void {
    this.focusOpen.set(false);
    this.enrichmentOpen.update((v) => !v);
  }

  selectEvidenceTab(tab: EvidenceStageTab): void {
    const wasMaximized = !!this.investigations.maximizedPanel();
    this.manualTab.set(tab);
    this.inspectingDetail.set(tab !== 'brief');
    // Manual tab picks clear chat steering so the next chat click can re-fire.
    this.investigations.clearChatPanelFocus();
    if (tab === 'brief') {
      this.briefHighlightSection.set(null);
    } else {
      this.investigations.setPanelFocus(tab as Exclude<PanelFocus, null>);
    }
    if (wasMaximized) {
      this.investigations.restorePanels();
      this.investigations.toggleMaximize(tab);
    }
  }

  toggleMaximize(panel: EvidenceStageTab): void {
    this.investigations.toggleMaximize(panel);
  }

  isMaximized(panel: EvidenceStageTab): boolean {
    return this.investigations.maximizedPanel() === panel;
  }

  isActiveTab(panel: EvidenceStageTab): boolean {
    return this.activeEvidenceTab() === panel;
  }

  roleLabel(role: string): string {
    return role === 'ciso' ? 'CISO' : 'SOC analyst';
  }

  densityLabel(): string {
    return this.compactDensity() ? 'Compact' : 'Detail';
  }

  statusLabel(): string {
    switch (this.investigations.status()) {
      case 'building':
        return 'Building investigation…';
      case 'ready':
        return 'Investigation ready';
      case 'empty':
        return 'No events in window';
      case 'error':
        return this.investigations.error() ?? 'Build failed';
      default:
        return 'Investigation not built yet';
    }
  }

  private shortTime(iso: string): string {
    return formatSbDateShort(iso);
  }
}
