import { DatePipe } from '@angular/common';
import {
  Component,
  DestroyRef,
  ElementRef,
  computed,
  effect,
  inject,
  input,
  output,
  signal,
  viewChild,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { forkJoin, of } from 'rxjs';
import { catchError, finalize, map } from 'rxjs/operators';

import { InvestigationsApi } from '../../../shared/api/investigations.api';
import type {
  AttackTechniqueRef,
  BlastRadiusItemDto,
  Citation,
  CoverageGapDto,
  EvidenceEventDto,
  FindingDto,
  TimelineEntryDto,
} from '../../../shared/api';
import { SB_DATE_SHORT, SB_DATE_TIME } from '../../../shared/datetime';
import {
  formatSourceLabel,
  normalizeSourceKey,
} from '../../../shared/source';
import {
  CitationDrawerService,
  CiteChipComponent,
  PanelShellComponent,
  TechniqueChipComponent,
} from '../../../shared/ui';
import type {
  BriefSectionId,
  InvestigationStatus,
} from '../investigation.store';
import { InvestigationStore } from '../investigation.store';
import { EmptyStateComponent } from '../empty-state.component';
import {
  blastForTimelineEntry,
  gapsForTimelineEntry,
  techniquesForTimelineEntry,
} from '../timeline-techniques';

export type { BriefSectionId };

interface PhaseTimelineEvent {
  citation: Citation;
  event: EvidenceEventDto | null;
  label: string;
  detail: string | null;
  source: string | null;
  fields: { key: string; value: string }[];
}

@Component({
  selector: 'app-attack-brief',
  imports: [
    PanelShellComponent,
    EmptyStateComponent,
    CiteChipComponent,
    TechniqueChipComponent,
    DatePipe,
  ],
  template: `
    <app-panel-shell
      title="Attack brief"
      panelId="brief"
      [maximized]="maximized()"
      [compact]="compact()"
      (maximizeToggle)="maximizeToggle.emit()"
    >
      @switch (status()) {
        @case ('building') {
          <app-empty-state
            title="Building investigation…"
            detail="Correlating evidence into a cited intrusion path."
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
            title="No brief for this window"
            detail="Widen the focus window or Refresh after evidence is available."
          />
        }
        @default {
          @if (!entries().length) {
            <app-empty-state
              title="No intrusion path yet"
              detail="Build or refresh an investigation to see the attack brief."
            />
          } @else {
            <article class="brief" #briefRoot aria-label="Attack brief narrative">
              <header class="brief__situation">
                <p class="brief__eyebrow">Intrusion path</p>
                <h3 class="brief__incident">{{ incidentTitle() }}</h3>
                @if (windowLabel(); as win) {
                  <p class="brief__window">{{ win }}</p>
                }
                @if (situationLead(); as lead) {
                  <p class="brief__lead">{{ lead }}</p>
                }
              </header>

              <div
                class="brief__drive"
                [class.brief__drive--focus]="!!highlightSection()"
              >
                <nav
                  id="brief-chronology"
                  class="brief__spine"
                  aria-labelledby="brief-chronology-heading"
                >
                  <h4 id="brief-chronology-heading" class="brief__heading">
                    Chronology
                  </h4>
                  <ol class="brief__spine-list" role="listbox" aria-label="Attack phases">
                    @for (entry of entries(); track entry.order; let i = $index) {
                      <li>
                        <button
                          type="button"
                          class="brief__spine-item"
                          role="option"
                          [style.--step-i]="i"
                          [class.brief__spine-item--active]="
                            selectedOrder() === entry.order
                          "
                          [attr.aria-selected]="selectedOrder() === entry.order"
                          (click)="selectStep(entry.order)"
                        >
                          <span class="brief__spine-phase">{{
                            phaseLabel(entry.phase)
                          }}</span>
                          <span class="brief__spine-meta">
                            @if (entryTime(entry); as when) {
                              <time [attr.datetime]="when">{{
                                when | date: dateShortFmt
                              }}</time>
                            }
                            @if (stepTechniques(entry).length; as n) {
                              <span class="brief__spine-count"
                                >{{ n }} tech</span
                              >
                            }
                          </span>
                        </button>
                      </li>
                    }
                  </ol>
                </nav>

                <section
                  id="brief-detail"
                  class="brief__detail"
                  aria-labelledby="brief-detail-heading"
                >
                  @if (selectedEntry(); as entry) {
                    <header class="brief__detail-head">
                      <div class="brief__detail-meta">
                        <h4 id="brief-detail-heading" class="brief__phase">
                          {{ phaseLabel(entry.phase) }}
                        </h4>
                        @if (entryTime(entry); as when) {
                          <time class="brief__time" [attr.datetime]="when">
                            {{ when | date: dateShortFmt }}
                          </time>
                        }
                      </div>
                      <p class="brief__summary">
                        {{ phaseNarrative(entry) }}
                      </p>
                    </header>

                    <div class="brief__block">
                      <h5 class="brief__subhead">
                        MITRE ATT&amp;CK Enterprise techniques
                      </h5>
                      @if (selectedTechniques().length) {
                        <ul
                          class="brief__tech-row"
                          aria-label="MITRE ATT&amp;CK Enterprise techniques"
                        >
                          @for (
                            tech of visibleTechs(selectedTechniques());
                            track tech.technique_id
                          ) {
                            <li>
                              <app-technique-chip
                                [technique]="tech"
                                [showName]="true"
                              />
                            </li>
                          }
                          @if (
                            selectedTechniques().length > techLimit()
                          ) {
                            <li class="brief__more">
                              +{{
                                selectedTechniques().length - techLimit()
                              }}
                            </li>
                          }
                        </ul>
                      } @else {
                        <p class="brief__muted">
                          No ATT&amp;CK techniques mapped to this step.
                        </p>
                      }
                    </div>

                    <div class="brief__block">
                      <h5 class="brief__subhead">
                        Evidence
                        <span class="brief__subhead-meta"
                          >{{ entry.citations.length }} event(s) ·
                          chronological</span
                        >
                      </h5>
                      @if (eventsLoading()) {
                        <p class="brief__muted">Loading events…</p>
                      } @else if (eventsError()) {
                        <p class="brief__muted">{{ eventsError() }}</p>
                      } @else if (!phaseEvents().length) {
                        <p class="brief__muted">
                          No events resolved for this phase.
                        </p>
                      } @else {
                        <ol class="brief__track">
                          @for (
                            row of phaseEvents();
                            track row.citation.ref_id;
                            let i = $index
                          ) {
                            <li
                              class="brief__step"
                              [class.brief__step--flash]="
                                isHighlightedEvent(row.citation)
                              "
                              [attr.id]="eventDomId(row.citation.ref_id)"
                              [style.--step-i]="i"
                            >
                              <div class="brief__step-main">
                                <div class="brief__step-meta">
                                  <time
                                    [attr.datetime]="row.citation.timestamp"
                                  >
                                    {{
                                      row.citation.timestamp
                                        | date: dateTimeFmt
                                    }}
                                  </time>
                                  <app-cite-chip
                                    [citation]="row.citation"
                                    (activated)="
                                      highlightEvent($event)
                                    "
                                  />
                                  @if (row.source) {
                                    <span
                                      class="brief__source"
                                      [attr.data-source]="
                                        sourceKey(row.source)
                                      "
                                      >{{ sourceLabel(row.source) }}</span
                                    >
                                  }
                                </div>
                                <p class="brief__step-label">{{ row.label }}</p>
                              </div>
                              <div class="brief__step-side">
                                @if (visibleFields(row.fields).length) {
                                  <dl class="brief__fields">
                                    @for (
                                      field of visibleFields(row.fields);
                                      track field.key
                                    ) {
                                      <div class="brief__field">
                                        <dt>{{ field.key }}</dt>
                                        <dd>{{ field.value }}</dd>
                                      </div>
                                    }
                                  </dl>
                                } @else {
                                  <p class="brief__step-detail">
                                    {{
                                      row.detail ||
                                        'No additional SIEM fields on this event.'
                                    }}
                                  </p>
                                }
                              </div>
                            </li>
                          }
                        </ol>
                      }
                    </div>

                    <div
                      id="brief-scope"
                      class="brief__block"
                      [class.brief__block--focus]="
                        highlightSection() === 'scope'
                      "
                    >
                      <h5 class="brief__subhead">Related scope</h5>
                      @if (selectedBlast().length) {
                        <div class="brief__scope-grid">
                          @if (selectedHosts().length) {
                            <div class="brief__scope-group">
                              <span class="brief__kind">Hosts</span>
                              <ul class="brief__scope-chips">
                                @for (
                                  item of selectedHosts();
                                  track item.value
                                ) {
                                  <li>
                                    <button
                                      type="button"
                                      class="brief__entity-chip"
                                      [attr.title]="scopeTitle(item)"
                                      (click)="openFirstCite(item, 'Blast citation')"
                                    >
                                      {{ item.value }}
                                    </button>
                                  </li>
                                }
                              </ul>
                            </div>
                          }
                          @if (selectedAccounts().length) {
                            <div class="brief__scope-group">
                              <span class="brief__kind">Accounts</span>
                              <ul class="brief__scope-chips">
                                @for (
                                  item of selectedAccounts();
                                  track item.value
                                ) {
                                  <li>
                                    <button
                                      type="button"
                                      class="brief__entity-chip"
                                      [attr.title]="scopeTitle(item)"
                                      (click)="openFirstCite(item, 'Blast citation')"
                                    >
                                      {{ item.value }}
                                    </button>
                                  </li>
                                }
                              </ul>
                            </div>
                          }
                        </div>
                      } @else {
                        <p class="brief__muted">
                          No hosts or accounts linked to this step’s citations.
                        </p>
                      }
                    </div>

                    <div
                      id="brief-gaps"
                      class="brief__block"
                      [class.brief__block--focus]="
                        highlightSection() === 'gaps'
                      "
                    >
                      <h5 class="brief__subhead">Confidence</h5>
                      @if (selectedGaps().length) {
                        <ul class="brief__gaps">
                          @for (gap of selectedGaps(); track gap.gap_id) {
                            <li class="brief__gap">
                              <div class="brief__gap-meta">
                                <span class="brief__gap-id">{{
                                  gap.gap_id
                                }}</span>
                                <span class="brief__gap-out">{{
                                  gap.enrichment_outcome
                                }}</span>
                              </div>
                              <p class="brief__gap-desc">
                                {{ gap.description }}
                              </p>
                              @if (
                                !compact() &&
                                gap.limits_confidence_for?.length
                              ) {
                                <p class="brief__gap-limits">
                                  Limits:
                                  {{
                                    gap.limits_confidence_for.join(', ')
                                  }}
                                </p>
                              }
                            </li>
                          }
                        </ul>
                      } @else {
                        <p class="brief__muted">
                          No confidence limits flagged for this phase.
                        </p>
                      }
                    </div>
                  }
                </section>
              </div>

            </article>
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

    .brief {
      padding: var(--sb-space-2);
      display: grid;
      gap: var(--sb-space-2);
      min-height: 0;
    }

    .brief__situation {
      padding-bottom: 0.4rem;
      border-bottom: 1px solid
        color-mix(in srgb, var(--sb-color-text) 12%, transparent);
    }

    .brief__eyebrow {
      margin: 0 0 0.25rem;
      font-size: 0.72rem;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: var(--sb-color-accent);
    }

    .brief__incident {
      margin: 0;
      font-family: var(--sb-font-display);
      font-size: 1.05rem;
      font-weight: 650;
      line-height: 1.25;
    }

    .brief__window {
      margin: 0.2rem 0 0;
      font-size: 0.74rem;
      color: color-mix(in srgb, var(--sb-color-text) 58%, transparent);
    }

    .brief__lead {
      margin: 0.55rem 0 0;
      max-width: 52rem;
      font-size: 0.86rem;
      line-height: 1.45;
      color: color-mix(in srgb, var(--sb-color-text) 88%, transparent);
    }

    .brief__drive {
      display: grid;
      grid-template-columns: minmax(9.5rem, 30%) minmax(0, 1fr);
      gap: var(--sb-space-2);
      min-height: 0;
      align-items: start;
    }

    .brief__drive--focus {
      outline: 1px solid
        color-mix(in srgb, var(--sb-color-accent) 35%, transparent);
      outline-offset: 4px;
      border-radius: var(--sb-radius);
    }

    .brief__spine,
    .brief__detail {
      scroll-margin-top: 0.75rem;
      min-width: 0;
    }

    .brief__heading {
      margin: 0 0 0.4rem;
      font-size: 0.68rem;
      font-weight: 650;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: color-mix(in srgb, var(--sb-color-text) 65%, transparent);
    }

    .brief__spine-list {
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      gap: 0.15rem;
      border-left: 2px solid
        color-mix(in srgb, var(--sb-color-accent) 40%, transparent);
    }

    .brief__spine-item {
      width: 100%;
      display: grid;
      gap: 0.1rem;
      margin: 0;
      padding: 0.35rem 0.5rem;
      border: 1px solid transparent;
      border-radius: 0 var(--sb-radius) var(--sb-radius) 0;
      border-left: 2px solid transparent;
      margin-left: -2px;
      background: transparent;
      color: inherit;
      font: inherit;
      text-align: left;
      cursor: pointer;
      animation: brief-in 280ms ease both;
      animation-delay: calc(var(--step-i, 0) * 40ms);
      transition:
        border-color 160ms ease,
        background-color 160ms ease;
    }

    .brief__spine-item:hover {
      background: color-mix(in srgb, var(--sb-color-accent) 8%, transparent);
    }

    .brief__spine-item--active {
      border-color: color-mix(in srgb, var(--sb-color-accent) 35%, transparent);
      border-left-color: var(--sb-color-accent);
      background: color-mix(in srgb, var(--sb-color-accent) 12%, transparent);
    }

    .brief__spine-phase {
      font-size: 0.72rem;
      font-weight: 650;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      color: var(--sb-color-accent);
    }

    .brief__spine-meta {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      font-size: 0.72rem;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
      font-variant-numeric: tabular-nums;
    }

    .brief__spine-count {
      letter-spacing: 0.04em;
      text-transform: uppercase;
    }

    .brief__detail {
      display: grid;
      gap: 0.65rem;
      padding: var(--sb-space-2);
      border-radius: var(--sb-radius);
      border: 1px solid
        color-mix(in srgb, var(--sb-color-text) 12%, transparent);
      background: color-mix(in srgb, var(--sb-color-bg) 35%, transparent);
    }

    .brief__detail-meta {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 0.35rem;
      margin-bottom: 0.2rem;
    }

    .brief__phase {
      margin: 0;
      font-size: 0.78rem;
      font-weight: 650;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      color: var(--sb-color-accent);
    }

    .brief__time {
      font-size: 0.75rem;
      font-variant-numeric: tabular-nums;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }

    .brief__summary {
      margin: 0;
      font-size: 0.88rem;
      line-height: 1.35;
    }

    .brief__block {
      scroll-margin-top: 0.5rem;
      padding: 0.35rem 0.4rem;
      margin: 0;
      border-radius: var(--sb-radius);
      border: 1px solid transparent;
      transition:
        border-color 180ms ease,
        background-color 180ms ease;
    }

    .brief__block--focus {
      border-color: color-mix(in srgb, var(--sb-color-accent) 45%, transparent);
      background: color-mix(in srgb, var(--sb-color-accent) 8%, transparent);
    }

    .brief__subhead {
      margin: 0 0 0.3rem;
      font-size: 0.65rem;
      font-weight: 650;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: color-mix(in srgb, var(--sb-color-text) 60%, transparent);
    }

    .brief__muted {
      margin: 0;
      font-size: 0.78rem;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }

    .brief__tech-row {
      list-style: none;
      margin: 0;
      padding: 0;
      display: flex;
      flex-wrap: wrap;
      gap: var(--sb-space-1);
    }

    .brief__subhead-meta {
      margin-left: 0.45rem;
      font-size: 0.68rem;
      font-weight: 500;
      letter-spacing: 0.02em;
      text-transform: none;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }

    .brief__more {
      font-size: 0.7rem;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
      align-self: center;
    }

    .brief__track {
      list-style: none;
      margin: 0.35rem 0 0;
      padding: 0 0 0 0.65rem;
      display: grid;
      gap: 0.5rem;
      border-left: 2px solid
        color-mix(in srgb, var(--sb-color-accent) 40%, transparent);
    }

    .brief__step {
      display: grid;
      grid-template-columns: minmax(10rem, 0.42fr) minmax(0, 1fr);
      gap: 0.5rem 0.85rem;
      padding: 0.3rem 0.3rem 0.4rem 0.55rem;
      border-radius: var(--sb-radius);
      animation: brief-in 220ms ease both;
      animation-delay: calc(var(--step-i, 0) * 28ms);
    }

    .brief__step:hover {
      background: color-mix(in srgb, var(--sb-color-accent) 6%, transparent);
    }

    .brief__step--flash {
      border: 1px solid color-mix(in srgb, var(--sb-color-accent) 55%, transparent);
      background: color-mix(in srgb, var(--sb-color-accent) 16%, transparent);
      box-shadow: 0 0 0 1px color-mix(in srgb, var(--sb-color-accent) 25%, transparent);
      animation: brief-flash 1.2s ease;
    }

    @keyframes brief-flash {
      0% {
        background: color-mix(in srgb, var(--sb-color-accent) 28%, transparent);
      }
      100% {
        background: color-mix(in srgb, var(--sb-color-accent) 16%, transparent);
      }
    }

    .brief__step-main,
    .brief__step-side {
      min-width: 0;
    }

    .brief__step-meta {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.35rem;
      margin-bottom: 0.15rem;
      font-size: 0.7rem;
      font-variant-numeric: tabular-nums;
      color: color-mix(in srgb, var(--sb-color-text) 58%, transparent);
    }

    .brief__source {
      font-size: 0.62rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      font-weight: 650;
      color: var(--sb-source, color-mix(in srgb, var(--sb-color-accent) 75%, white));
    }

    .brief__step-label {
      margin: 0;
      font-size: 0.86rem;
      font-weight: 600;
      line-height: 1.3;
    }

    .brief__step-detail {
      margin: 0;
      font-size: 0.76rem;
      color: color-mix(in srgb, var(--sb-color-text) 65%, transparent);
    }

    .brief__fields {
      margin: 0;
      display: grid;
      gap: 0.18rem;
    }

    .brief__field {
      display: grid;
      grid-template-columns: minmax(5rem, 0.35fr) minmax(0, 1fr);
      gap: 0.3rem 0.5rem;
      font-size: 0.72rem;
      line-height: 1.35;
    }

    .brief__field dt {
      margin: 0;
      color: color-mix(in srgb, var(--sb-color-text) 50%, transparent);
      font-weight: 500;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .brief__field dd {
      margin: 0;
      color: color-mix(in srgb, var(--sb-color-text) 90%, transparent);
      overflow-wrap: anywhere;
      word-break: break-word;
    }

    .brief__scope-grid {
      display: grid;
      gap: 0.4rem;
    }

    .brief__scope-group {
      display: grid;
      grid-template-columns: 4.25rem minmax(0, 1fr);
      gap: 0.35rem 0.5rem;
      align-items: start;
    }

    .brief__scope-chips {
      list-style: none;
      margin: 0;
      padding: 0;
      display: flex;
      flex-wrap: wrap;
      gap: 0.25rem;
    }

    .brief__entity-chip {
      margin: 0;
      padding: 0.12rem 0.4rem;
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 18%, transparent);
      background: color-mix(in srgb, var(--sb-color-surface) 70%, transparent);
      color: inherit;
      font: inherit;
      font-size: 0.78rem;
      line-height: 1.25;
      cursor: pointer;
      max-width: 100%;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .brief__entity-chip:hover {
      border-color: var(--sb-color-accent);
      color: var(--sb-color-accent);
    }

    .brief__gaps {
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      gap: 0.35rem;
    }

    .brief__gap {
      display: grid;
      gap: 0.15rem;
      padding: 0.25rem 0;
      border-bottom: 1px solid
        color-mix(in srgb, var(--sb-color-text) 8%, transparent);
    }

    .brief__gap:last-child {
      border-bottom: none;
    }

    .brief__kind,
    .brief__gap-id {
      font-size: 0.68rem;
      font-weight: 650;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: var(--sb-color-accent);
      padding-top: 0.15rem;
    }

    .brief__gap-out {
      font-size: 0.72rem;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
      margin-left: auto;
    }

    .brief__gap-meta {
      display: flex;
      justify-content: space-between;
      gap: 0.35rem;
    }

    .brief__gap-desc {
      margin: 0;
      font-size: 0.8rem;
      line-height: 1.35;
    }

    .brief__gap-limits {
      margin: 0;
      font-size: 0.75rem;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }

    @keyframes brief-in {
      from {
        opacity: 0;
        transform: translateY(0.35rem);
      }
      to {
        opacity: 1;
        transform: translateY(0);
      }
    }

    @media (max-width: 720px) {
      .brief__drive {
        grid-template-columns: 1fr;
      }

      .brief__step {
        grid-template-columns: 1fr;
      }
    }

    @media (prefers-reduced-motion: reduce) {
      .brief__spine-item,
      .brief__block {
        animation: none;
        transition: none;
      }
    }
  `,
})
export class AttackBriefComponent {
  private readonly drawer = inject(CitationDrawerService);
  private readonly api = inject(InvestigationsApi);
  private readonly destroyRef = inject(DestroyRef);
  private readonly investigations = inject(InvestigationStore);
  private readonly briefRoot = viewChild<ElementRef<HTMLElement>>('briefRoot');

  readonly status = input<InvestigationStatus>('idle');
  readonly entries = input<TimelineEntryDto[]>([]);
  readonly findings = input<FindingDto[]>([]);
  readonly blast = input<BlastRadiusItemDto[]>([]);
  readonly gaps = input<CoverageGapDto[]>([]);
  readonly incidentTitle = input('Active incident');
  readonly windowLabel = input<string | null>(null);
  readonly highlightSection = input<BriefSectionId | null>(null);
  /** Bumps when chat re-focuses the same section so scroll re-runs. */
  readonly highlightToken = input(0);
  readonly maximized = input(false);
  readonly compact = input(false);
  readonly maximizeToggle = output<void>();
  readonly dateShortFmt = SB_DATE_SHORT;
  readonly dateTimeFmt = SB_DATE_TIME;

  readonly selectedOrder = signal<number | null>(null);
  readonly eventsLoading = signal(false);
  readonly eventsError = signal<string | null>(null);
  readonly phaseEvents = signal<PhaseTimelineEvent[]>([]);
  readonly highlightedRefId = signal<string | null>(null);
  private readonly lastScrollKey = signal<string | null>(null);
  private readonly lastCitationEpoch = signal(0);
  private readonly eventCache = new Map<string, PhaseTimelineEvent[]>();

  readonly techLimit = computed(() => (this.compact() ? 3 : 6));
  readonly fieldLimit = computed(() => (this.compact() ? 6 : 12));

  readonly selectedEntry = computed(() => {
    const items = this.entries();
    const order = this.selectedOrder();
    if (!items.length) {
      return null;
    }
    return items.find((e) => e.order === order) ?? items[0] ?? null;
  });

  readonly selectedTechniques = computed(() => {
    const entry = this.selectedEntry();
    return entry ? techniquesForTimelineEntry(entry, this.findings()) : [];
  });

  readonly selectedBlast = computed(() => {
    const entry = this.selectedEntry();
    return entry ? blastForTimelineEntry(entry, this.blast()) : [];
  });

  readonly selectedHosts = computed(() =>
    this.selectedBlast().filter((i) => i.kind === 'host'),
  );

  readonly selectedAccounts = computed(() =>
    this.selectedBlast().filter((i) => i.kind === 'account'),
  );

  readonly selectedGaps = computed(() => {
    const entry = this.selectedEntry();
    return entry ? gapsForTimelineEntry(entry, this.gaps()) : [];
  });

  /**
   * Board-ready root-cause glance: earliest evidenced phase + vector uncertainty.
   * Deterministic from timeline/gaps — no LLM.
   */
  readonly situationLead = computed(() => {
    const items = this.entries();
    if (!items.length) {
      return null;
    }
    const earliest = [...items].sort((a, b) => {
      const ta = this.entryTime(a) ?? '';
      const tb = this.entryTime(b) ?? '';
      if (ta && tb && ta !== tb) {
        return ta.localeCompare(tb);
      }
      return a.order - b.order;
    })[0];
    if (!earliest) {
      return null;
    }

    const phase = this.phaseLabel(earliest.phase);
    const narrative = (
      earliest.executive_summary?.trim() ||
      earliest.summary.trim() ||
      ''
    ).replace(/\s+/g, ' ');
    const short =
      narrative.length > 220
        ? `${narrative.slice(0, 217).trimEnd()}…`
        : narrative;

    const gaps = this.gaps();
    const emailGap = gaps.find(
      (g) =>
        g.gap_id === 'GAP-NO-EMAIL' ||
        /phish|mail-based|email channel/i.test(g.description),
    );
    const parts: string[] = [];
    if (short) {
      parts.push(`Earliest evidenced activity (${phase}): ${short}`);
    } else {
      parts.push(`Earliest evidenced activity is categorized as ${phase}.`);
    }
    if (emailGap) {
      parts.push(
        'Spear-phishing or mail-based initial access cannot be confirmed or ruled out — no email channel in the evidence.',
      );
    }
    return parts.join(' ');
  });

  constructor() {
    effect(() => {
      const items = this.entries();
      const current = this.selectedOrder();
      if (!items.length) {
        this.selectedOrder.set(null);
        this.phaseEvents.set([]);
        return;
      }
      if (current !== null && items.some((e) => e.order === current)) {
        return;
      }
      this.selectedOrder.set(items[0]!.order);
    });

    effect(() => {
      const entry = this.selectedEntry();
      if (!entry) {
        this.phaseEvents.set([]);
        this.eventsError.set(null);
        this.eventsLoading.set(false);
        return;
      }
      this.loadPhaseEvents(entry);
    });

    effect(() => {
      const target = this.investigations.citationFocus();
      if (!target || target.epoch === this.lastCitationEpoch()) {
        return;
      }
      this.lastCitationEpoch.set(target.epoch);
      if (target.timelineOrder !== null) {
        this.selectedOrder.set(target.timelineOrder);
      }
      this.highlightedRefId.set(target.refId || null);
      if (target.refId) {
        queueMicrotask(() => this.scrollToHighlightedEvent(target.refId));
      }
    });

    effect(() => {
      // After events resolve for the focused phase, scroll to the highlighted row.
      const target = this.investigations.citationFocus();
      const rows = this.phaseEvents();
      if (!target || this.eventsLoading() || !rows.length) {
        return;
      }
      if (target.refId !== this.highlightedRefId()) {
        return;
      }
      if (!rows.some((r) => r.citation.ref_id === target.refId)) {
        return;
      }
      queueMicrotask(() => this.scrollToHighlightedEvent(target.refId));
    });

    effect(() => {
      const section = this.highlightSection();
      const token = this.highlightToken();
      if (!section) {
        this.lastScrollKey.set(null);
        return;
      }
      const key = `${section}:${token}`;
      if (key === this.lastScrollKey()) {
        return;
      }
      queueMicrotask(() => {
        const root = this.briefRoot()?.nativeElement;
        const targetId =
          section === 'chronology' ? 'brief-chronology' : `brief-${section}`;
        const el = root?.querySelector(`#${targetId}`);
        if (el instanceof HTMLElement) {
          el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
          this.lastScrollKey.set(key);
        }
      });
    });
  }

  selectStep(order: number): void {
    this.selectedOrder.set(order);
  }

  isHighlightedEvent(cite: Citation): boolean {
    return this.highlightedRefId() === cite.ref_id;
  }

  eventDomId(refId: string): string {
    return `brief-event-${refId}`;
  }

  highlightEvent(cite: Citation): void {
    this.highlightedRefId.set(cite.ref_id);
    queueMicrotask(() => this.scrollToHighlightedEvent(cite.ref_id));
  }

  private scrollToHighlightedEvent(refId: string): void {
    const root = this.briefRoot()?.nativeElement;
    const el = root?.querySelector(`#${this.eventDomId(refId)}`);
    if (el instanceof HTMLElement) {
      el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
  }

  sourceKey(raw: string | null | undefined): string | null {
    return normalizeSourceKey(raw);
  }

  sourceLabel(raw: string | null | undefined): string {
    return formatSourceLabel(raw) || raw || '';
  }

  visibleFields(
    fields: { key: string; value: string }[],
  ): { key: string; value: string }[] {
    return fields.slice(0, this.fieldLimit());
  }

  phaseLabel(phase: string): string {
    return phase.replace(/_/g, ' ');
  }

  stepTechniques(entry: TimelineEntryDto): AttackTechniqueRef[] {
    return techniquesForTimelineEntry(entry, this.findings());
  }

  visibleTechs(techs: AttackTechniqueRef[]): AttackTechniqueRef[] {
    return techs.slice(0, this.techLimit());
  }

  /** CISO compact → executive template; analyst → technical summary. */
  phaseNarrative(entry: TimelineEntryDto): string {
    if (this.compact()) {
      const exec = entry.executive_summary?.trim();
      if (exec) {
        return exec;
      }
      return this.shortSummary(entry.summary);
    }
    return entry.summary;
  }

  shortSummary(summary: string): string {
    if (summary.length <= 160) {
      return summary;
    }
    return `${summary.slice(0, 157).trimEnd()}…`;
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

  openCite(cite: Citation, context: string): void {
    this.drawer.show(cite, context);
  }

  openFirstCite(item: BlastRadiusItemDto, context: string): void {
    const cite = item.citations[0];
    if (cite) {
      this.drawer.show(cite, context);
    }
  }

  scopeTitle(item: BlastRadiusItemDto): string {
    const n = item.citations.length;
    return `${item.kind}: ${item.value} · ${n} citation(s)`;
  }

  private loadPhaseEvents(entry: TimelineEntryDto): void {
    const key = `phase:${entry.order}:${entry.citations.map((c) => c.ref_id).join(',')}`;
    const cached = this.eventCache.get(key);
    if (cached?.every((row) => Array.isArray(row.fields))) {
      this.phaseEvents.set(cached);
      this.eventsError.set(null);
      this.eventsLoading.set(false);
      return;
    }

    const citations = [...entry.citations].sort((a, b) =>
      a.timestamp.localeCompare(b.timestamp),
    );
    if (!citations.length) {
      this.phaseEvents.set([]);
      this.eventsError.set(null);
      this.eventsLoading.set(false);
      return;
    }

    this.eventsLoading.set(true);
    this.eventsError.set(null);
    this.phaseEvents.set([]);

    forkJoin(
      citations.map((cite) =>
        this.api.resolveCitation(cite).pipe(
          map((res) => this.toRow(cite, res.event)),
          catchError(() => of(this.toRow(cite, null))),
        ),
      ),
    )
      .pipe(
        takeUntilDestroyed(this.destroyRef),
        finalize(() => this.eventsLoading.set(false)),
      )
      .subscribe({
        next: (rows) => {
          const ordered = [...rows].sort((a, b) =>
            a.citation.timestamp.localeCompare(b.citation.timestamp),
          );
          this.eventCache.set(key, ordered);
          if (this.selectedEntry()?.order === entry.order) {
            this.phaseEvents.set(ordered);
          }
        },
        error: () => {
          if (this.selectedEntry()?.order === entry.order) {
            this.eventsError.set('Could not load phase events.');
          }
        },
      });
  }

  private toRow(
    citation: Citation,
    event: EvidenceEventDto | null,
  ): PhaseTimelineEvent {
    if (!event) {
      return {
        citation,
        event: null,
        label: `${citation.ref_type}:${citation.ref_id}`,
        detail: citation.source_type ?? null,
        source: citation.source_type ?? null,
        fields: [],
      };
    }
    const raw = event.raw_fields ?? {};
    const prefer = [
      'hostname',
      'source_host',
      'dest_host',
      'src_host',
      'dst_host',
      'username',
      'user',
      'account',
      'process_name',
      'parent_process',
      'command_line',
      'file_name',
      'service_name',
      'service_path',
      'dst_ip',
      'dst_port',
      'src_ip',
      'src_port',
      'logon_type',
      'status',
      'target_process',
    ];
    const fields: { key: string; value: string }[] = [];
    const seen = new Set<string>();
    const pushField = (key: string, val: unknown) => {
      if (val === undefined || val === null) {
        return;
      }
      const text = String(val).trim();
      if (!text || seen.has(key)) {
        return;
      }
      seen.add(key);
      fields.push({ key, value: text });
    };
    for (const key of prefer) {
      pushField(key, raw[key]);
    }
    for (const [key, val] of Object.entries(raw)) {
      if (fields.length >= 12) {
        break;
      }
      pushField(key, val);
    }
    const detail = fields.length
      ? fields
          .slice(0, 2)
          .map((f) => `${f.key}=${f.value}`)
          .join(' · ')
      : event.source_type;
    return {
      citation,
      event,
      label: event.event_name,
      detail,
      source: event.source_type,
      fields,
    };
  }
}
