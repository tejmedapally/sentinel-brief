import {
  Component,
  computed,
  effect,
  inject,
  OnInit,
  signal,
} from '@angular/core';

import { AuthService } from '../../core/auth';
import type { PanelFocus } from '../../shared/api';
import { formatSbDateShort } from '../../shared/datetime';
import { normalizeEventId } from '../../shared/event-detail';
import {
  CitationDrawerComponent,
  CitationDrawerService,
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
import { AttackBriefComponent } from './panels/attack-brief.component';
import { AttackPanelComponent } from './panels/attack-panel.component';
import { BlastPanelComponent } from './panels/blast-panel.component';
import { GapsPanelComponent } from './panels/gaps-panel.component';
import { LogsPanelComponent } from './panels/logs-panel.component';
import { SummaryPanelComponent } from './panels/summary-panel.component';

const EVIDENCE_TABS: { id: EvidenceStageTab; label: string }[] = [
  { id: 'summary', label: 'Summary' },
  { id: 'brief', label: 'Brief' },
  { id: 'blast_radius', label: 'Blast' },
  { id: 'attack', label: 'ATT&CK' },
  { id: 'gaps', label: 'Gaps' },
  { id: 'logs', label: 'Logs' },
];

@Component({
  selector: 'app-workspace-page',
  imports: [
    ChatPanelComponent,
    AttackBriefComponent,
    BlastPanelComponent,
    AttackPanelComponent,
    GapsPanelComponent,
    SummaryPanelComponent,
    LogsPanelComponent,
    SourceLegendComponent,
    CitationDrawerComponent,
  ],
  templateUrl: './workspace.page.html',
  styleUrl: './workspace.page.css',
})
export class WorkspacePage implements OnInit {
  readonly auth = inject(AuthService);
  readonly investigations = inject(InvestigationStore);
  private readonly drawer = inject(CitationDrawerService);
  readonly evidenceTabs = EVIDENCE_TABS;
  readonly lookupError = signal<string | null>(null);

  /** Manual tab when chat is not steering the stage. */
  private readonly manualTab = signal<EvidenceStageTab>('summary');
  /** True while the user is on a dedicated FR panel tab. */
  private readonly inspectingDetail = signal(false);
  readonly briefHighlightToken = signal(0);
  readonly briefHighlightSection = signal<BriefSectionId | null>(null);

  /** CISO default: compact density; analyst: full investigative detail (FR-021). */
  readonly compactDensity = computed(
    () => this.auth.user()?.role === 'ciso',
  );

  readonly activeEvidenceTab = computed<EvidenceStageTab>(() => {
    // Prefer chat/citation navigation immediately (don't wait for the sync effect).
    const focus = this.investigations.panelFocus();
    const fromFocus = evidenceTabForFocus(focus);
    if (fromFocus && this.investigations.chatFocusEpoch() > 0) {
      return fromFocus;
    }
    return this.manualTab();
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
    return `${this.shortTime(state.window_start)} → ${this.shortTime(state.window_end)}`;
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

  onInvestigationChange(event: Event): void {
    const packName = (event.target as HTMLSelectElement).value;
    if (packName) {
      this.investigations.selectPack(packName);
    }
  }

  lookUpEvent(submit: Event, input: HTMLInputElement): void {
    submit.preventDefault();
    const eventId = normalizeEventId(input.value);
    if (!eventId) {
      this.lookupError.set('Enter an event ID such as EVT-0206.');
      return;
    }
    input.value = eventId;
    this.drawer.lookUp(eventId);
  }

  selectEvidenceTab(tab: EvidenceStageTab): void {
    this.manualTab.set(tab);
    this.inspectingDetail.set(tab !== 'brief');
    // Manual tab picks clear chat steering so the next chat click can re-fire.
    this.investigations.clearChatPanelFocus();
    if (tab === 'brief' || tab === 'summary' || tab === 'logs') {
      this.briefHighlightSection.set(null);
    } else {
      this.investigations.setPanelFocus(tab as Exclude<PanelFocus, null>);
    }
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
        return 'Loading investigation…';
      case 'ready':
        return 'Investigation ready';
      case 'empty':
        return 'No events in this investigation';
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
