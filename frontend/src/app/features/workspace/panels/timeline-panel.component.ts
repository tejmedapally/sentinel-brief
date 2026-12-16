import { DatePipe } from '@angular/common';
import { Component, computed, inject, input, output, signal } from '@angular/core';

import type {
  AttackTechniqueRef,
  Citation,
  FindingDto,
  TimelineEntryDto,
} from '../../../shared/api';
import { SB_DATE_TIME } from '../../../shared/datetime';
import {
  CitationDrawerService,
  CiteChipComponent,
  PanelShellComponent,
  TechniqueChipComponent,
} from '../../../shared/ui';
import type { InvestigationStatus } from '../investigation.store';
import { EmptyStateComponent } from '../empty-state.component';
import { techniquesForTimelineEntry } from '../timeline-techniques';

@Component({
  selector: 'app-timeline-panel',
  imports: [
    PanelShellComponent,
    EmptyStateComponent,
    CiteChipComponent,
    TechniqueChipComponent,
    DatePipe,
  ],
  template: `
    <app-panel-shell
      title="Attack timeline"
      panelId="timeline"
      [maximized]="maximized()"
      [compact]="compact()"
      (maximizeToggle)="maximizeToggle.emit()"
    >
      @switch (status()) {
        @case ('building') {
          <app-empty-state
            title="Building investigation…"
            detail="Correlating evidence into cited timeline phases."
          />
        }
        @case ('idle') {
          <app-empty-state
            title="Waiting to start"
            detail="Investigation will build when the workspace opens."
          />
        }
        @case ('error') {
          <app-empty-state
            title="Build failed"
            detail="Use Refresh to try again."
          />
        }
        @case ('empty') {
          <app-empty-state
            title="No timeline for this window"
            detail="Widen the focus window or Refresh after evidence is available."
          />
        }
        @default {
          @if (entries().length === 0) {
            <app-empty-state
              title="No timeline yet"
              detail="Build or refresh an investigation to see cited phases."
            />
          } @else {
            <div class="rail" role="list" aria-label="Chronological attack phases">
              @if (spanLabel(); as span) {
                <p class="rail__span">{{ span }}</p>
              }
              <ol class="rail__track">
                @for (entry of entries(); track entry.order; let i = $index) {
                  <li
                    class="rail__step"
                    role="listitem"
                    [style.--step-i]="i"
                    [class.rail__step--active]="activeOrder() === entry.order"
                    [class.rail__step--pad]="entryHasPad(entry)"
                  >
                    <div class="rail__axis" aria-hidden="true">
                      <span class="rail__node"></span>
                    </div>
                    <button
                      type="button"
                      class="rail__card"
                      (click)="selectEntry(entry)"
                      [attr.aria-expanded]="activeOrder() === entry.order"
                    >
                      <div class="rail__meta">
                        <span class="rail__phase">{{ phaseLabel(entry.phase) }}</span>
                        @if (entryTime(entry); as when) {
                          <time class="rail__time" [attr.datetime]="when">
                            {{ when | date: dateTimeFmt }}
                          </time>
                        }
                      </div>
                      <p class="rail__summary">{{ entry.summary }}</p>
                      @if (stepTechniques(entry); as techs) {
                        @if (techs.length) {
                          <ul
                            class="rail__techs"
                            aria-label="MITRE ATT&amp;CK Enterprise techniques"
                          >
                            @for (tech of visibleTechs(techs); track tech.technique_id) {
                              <li>
                                <app-technique-chip
                                  [technique]="tech"
                                  [showName]="true"
                                />
                              </li>
                            }
                            @if (techs.length > techLimit()) {
                              <li class="rail__more">+{{ techs.length - techLimit() }}</li>
                            }
                          </ul>
                        }
                      }
                      @if (entryHasPad(entry)) {
                        <p class="rail__pad-flag">Includes context-pad evidence</p>
                      }
                      <div class="rail__cites">
                        @for (cite of visibleCitations(entry); track cite.ref_id) {
                          <app-cite-chip
                            [citation]="cite"
                            (activated)="selectCitation($event)"
                          />
                        }
                        @if (entry.citations.length > citeLimit()) {
                          <span class="rail__more"
                            >+{{ entry.citations.length - citeLimit() }} more</span
                          >
                        }
                      </div>
                    </button>
                  </li>
                }
              </ol>
            </div>
          }
        }
      }
    </app-panel-shell>
  `,
  styles: `
    :host {
      display: block;
      min-height: 0;
      height: 100%;
    }

    .rail {
      padding: var(--sb-space-3);
      background:
        linear-gradient(
          180deg,
          color-mix(in srgb, var(--sb-color-accent) 8%, transparent),
          transparent 8rem
        );
    }

    .rail__span {
      margin: 0 0 var(--sb-space-3);
      font-size: 0.75rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }

    .rail__track {
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      gap: 0;
    }

    .rail__step {
      display: grid;
      grid-template-columns: 1.5rem minmax(0, 1fr);
      gap: var(--sb-space-3);
      animation: rail-in 320ms ease both;
      animation-delay: calc(var(--step-i, 0) * 45ms);
    }

    .rail__axis {
      position: relative;
      display: flex;
      justify-content: center;
    }

    .rail__axis::before {
      content: '';
      position: absolute;
      top: 0.85rem;
      bottom: -0.15rem;
      width: 2px;
      background: color-mix(in srgb, var(--sb-color-accent) 45%, transparent);
    }

    .rail__step:last-child .rail__axis::before {
      display: none;
    }

    .rail__node {
      position: relative;
      z-index: 1;
      width: 0.7rem;
      height: 0.7rem;
      margin-top: 0.85rem;
      border-radius: 50%;
      border: 2px solid var(--sb-color-accent);
      background: var(--sb-color-surface);
      box-shadow: 0 0 0 3px color-mix(in srgb, var(--sb-color-accent) 18%, transparent);
      transition: transform 160ms ease, background-color 160ms ease;
    }

    .rail__step--active .rail__node {
      background: var(--sb-color-accent);
      transform: scale(1.15);
    }

    .rail__card {
      width: 100%;
      margin: 0 0 var(--sb-space-3);
      padding: var(--sb-space-2) var(--sb-space-3);
      border: 1px solid transparent;
      border-left: 2px solid color-mix(in srgb, var(--sb-color-accent) 35%, transparent);
      border-radius: 0 var(--sb-radius) var(--sb-radius) 0;
      background: color-mix(in srgb, var(--sb-color-bg) 40%, transparent);
      color: inherit;
      font: inherit;
      text-align: left;
      cursor: pointer;
      transition: border-color 160ms ease, background-color 160ms ease;
    }

    .rail__card:hover,
    .rail__step--active .rail__card {
      border-color: color-mix(in srgb, var(--sb-color-accent) 35%, transparent);
      border-left-color: var(--sb-color-accent);
      background: color-mix(in srgb, var(--sb-color-surface) 70%, transparent);
    }

    .rail__step--pad .rail__card {
      border-left-color: color-mix(in srgb, var(--sb-color-accent) 55%, #c9a227);
    }

    .rail__meta {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: var(--sb-space-2);
      margin-bottom: 0.35rem;
    }

    .rail__phase {
      font-size: 0.72rem;
      font-weight: 650;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: var(--sb-color-accent);
    }

    .rail__time {
      font-size: 0.75rem;
      font-variant-numeric: tabular-nums;
      color: color-mix(in srgb, var(--sb-color-text) 58%, transparent);
    }

    .rail__summary {
      margin: 0 0 var(--sb-space-2);
      font-size: 0.9rem;
      line-height: 1.4;
    }

    .rail__techs {
      list-style: none;
      margin: 0 0 var(--sb-space-2);
      padding: 0;
      display: flex;
      flex-wrap: wrap;
      gap: var(--sb-space-1);
    }

    .rail__pad-flag {
      margin: 0 0 var(--sb-space-2);
      font-size: 0.7rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: color-mix(in srgb, var(--sb-color-accent) 60%, #c9a227);
    }

    .rail__cites {
      display: flex;
      flex-wrap: wrap;
      gap: var(--sb-space-1);
      align-items: center;
    }

    .rail__more {
      font-size: 0.72rem;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }

    @keyframes rail-in {
      from {
        opacity: 0;
        transform: translateY(0.4rem);
      }
      to {
        opacity: 1;
        transform: translateY(0);
      }
    }

    @media (prefers-reduced-motion: reduce) {
      .rail__step,
      .rail__node,
      .rail__card {
        animation: none;
        transition: none;
      }
    }
  `,
})
export class TimelinePanelComponent {
  private readonly drawer = inject(CitationDrawerService);

  readonly status = input<InvestigationStatus>('idle');
  readonly entries = input<TimelineEntryDto[]>([]);
  readonly findings = input<FindingDto[]>([]);
  readonly maximized = input(false);
  readonly compact = input(false);
  readonly maximizeToggle = output<void>();
  readonly dateTimeFmt = SB_DATE_TIME;

  readonly activeOrder = signal<number | null>(null);

  readonly citeLimit = computed(() => (this.compact() ? 2 : 4));
  readonly techLimit = computed(() => (this.compact() ? 2 : 4));

  readonly spanLabel = computed(() => {
    const items = this.entries();
    if (!items.length) {
      return null;
    }
    const times = items
      .map((e) => this.entryTime(e))
      .filter((t): t is string => !!t)
      .map((t) => Date.parse(t))
      .filter((n) => !Number.isNaN(n));
    if (!times.length) {
      return `${items.length} phase(s)`;
    }
    const start = new Date(Math.min(...times)).toISOString();
    const end = new Date(Math.max(...times)).toISOString();
    return `${items.length} phase(s) · ${start.slice(0, 16).replace('T', ' ')} → ${end.slice(0, 16).replace('T', ' ')} UTC`;
  });

  phaseLabel(phase: string): string {
    return phase.replace(/_/g, ' ');
  }

  stepTechniques(entry: TimelineEntryDto): AttackTechniqueRef[] {
    return techniquesForTimelineEntry(entry, this.findings());
  }

  visibleTechs(techs: AttackTechniqueRef[]): AttackTechniqueRef[] {
    return techs.slice(0, this.techLimit());
  }

  entryTime(entry: TimelineEntryDto): string | null {
    const times = entry.citations
      ?.map((c) => c.timestamp)
      .filter((t): t is string => !!t);
    if (!times?.length) {
      return null;
    }
    return times.slice().sort()[0] ?? null;
  }

  entryHasPad(entry: TimelineEntryDto): boolean {
    return entry.citations.some((c) => c.in_context_pad);
  }

  visibleCitations(entry: TimelineEntryDto): Citation[] {
    return entry.citations.slice(0, this.citeLimit());
  }

  selectEntry(entry: TimelineEntryDto): void {
    this.activeOrder.set(entry.order);
  }

  selectCitation(cite: Citation): void {
    this.drawer.show(cite, 'Timeline citation');
  }
}
