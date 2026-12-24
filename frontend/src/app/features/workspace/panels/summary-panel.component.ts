import { NgTemplateOutlet } from '@angular/common';
import { Component, computed, inject, input, output } from '@angular/core';

import type {
  Citation,
  ExfiltrationDto,
  IncidentDto,
  OverviewPointDto,
} from '../../../shared/api';
import { formatSbDateShort, formatSbDateZone } from '../../../shared/datetime';
import { formatSourceLabel } from '../../../shared/source';
import { CitationDrawerService, PanelShellComponent } from '../../../shared/ui';
import { phaseTitle, plainPhase } from '../brief-narrative';
import { EmptyStateComponent } from '../empty-state.component';
import {
  InvestigationStore,
  type EvidenceStageTab,
  type InvestigationStatus,
} from '../investigation.store';

/** Landing view: how bad it is, what happened, and what to do next. */
@Component({
  selector: 'app-summary-panel',
  imports: [NgTemplateOutlet, PanelShellComponent, EmptyStateComponent],
  template: `
    <app-panel-shell title="Incident summary">
      @if (status() === 'building') {
        <app-empty-state
          title="Building investigation…"
          detail="The summary appears when the evidence has been correlated."
        />
      } @else if (status() === 'error') {
        <app-empty-state title="Build failed" detail="Use Refresh to try again." />
      } @else if (overview(); as view) {
        <article class="sum">
          <header class="sum__top" [attr.data-severity]="view.severity">
            <p class="sum__verdict">
              <span class="sum__badge">{{ view.severity }}</span>
              <span class="sum__when">
                {{ shortTime(view.first_seen) }} to {{ zoneTime(view.last_seen) }}
              </span>
            </p>
            <h3 class="sum__headline">{{ view.headline }}</h3>
            <p class="sum__text">{{ incident()?.summary }}</p>
          </header>

          <ul class="sum__tiles" aria-label="Key numbers">
            <li>
              <button type="button" class="sum__tile" (click)="openTab.emit('blast_radius')">
                <strong>{{ systems() }}</strong>
                <span>{{ systems() === 1 ? 'system' : 'systems' }} reached</span>
              </button>
            </li>
            <li>
              <button type="button" class="sum__tile" (click)="openTab.emit('blast_radius')">
                <strong>{{ accounts() }}</strong>
                <span>{{ accounts() === 1 ? 'account' : 'accounts' }} used</span>
              </button>
            </li>
            <li>
              <button
                type="button"
                class="sum__tile"
                [class.sum__tile--warn]="!!view.data_uploaded"
                (click)="openTab.emit('brief')"
              >
                <strong>{{ view.data_uploaded ?? 'None' }}</strong>
                <span>{{ uploadLabel() }}</span>
              </button>
            </li>
            <li>
              <button type="button" class="sum__tile" (click)="openTab.emit('gaps')">
                <strong>{{ view.open_questions.length }}</strong>
                <span>open questions</span>
              </button>
            </li>
          </ul>

          <section class="sum__events" aria-labelledby="sum-events">
            <h4 id="sum-events" class="sum__heading">
              {{ view.events_total }} events reviewed
            </h4>
            <div class="sum__bar" aria-hidden="true">
              @for (part of split(); track part.key) {
                <span [attr.data-part]="part.key" [style.flex-grow]="part.count"></span>
              }
            </div>
            <ul class="sum__legend">
              @for (part of split(); track part.key) {
                <li [attr.data-part]="part.key">
                  <strong>{{ part.count }}</strong> {{ part.label }}
                </li>
              }
            </ul>
            <p class="sum__sources">
              Attack events by log:
              @for (source of view.sources; track source.source_type; let last = $last) {
                <span
                  >{{ sourceLabel(source.source_type) }} {{ source.linked }} of
                  {{ source.total }}{{ last ? '' : ', ' }}</span
                >
              }
            </p>
          </section>

          <div class="sum__cols">
            <div class="sum__col">
              @if (leadership()) {
                <ng-container [ngTemplateOutlet]="decisions" />
              }
              <section aria-labelledby="sum-actions">
                <h4 id="sum-actions" class="sum__heading">Next steps: first 2 hours</h4>
                <ol class="sum__list sum__list--steps">
                  @for (item of view.actions; track item.title) {
                    <li>
                      <ng-container
                        [ngTemplateOutlet]="point"
                        [ngTemplateOutletContext]="{ $implicit: item }"
                      />
                    </li>
                  }
                </ol>
                <p class="sum__note">
                  Recommendations for a person to approve. Sentinel Brief does not change any
                  system.
                </p>
              </section>
              @if (!leadership()) {
                <ng-container [ngTemplateOutlet]="decisions" />
              }
            </div>

            <div class="sum__col">
              <section aria-labelledby="sum-why">
                <h4 id="sum-why" class="sum__heading">Why it is {{ view.severity }}</h4>
                <ul class="sum__list">
                  @for (item of view.severity_reasons; track item.title) {
                    <li>
                      <ng-container
                        [ngTemplateOutlet]="point"
                        [ngTemplateOutletContext]="{ $implicit: item }"
                      />
                    </li>
                  }
                </ul>
              </section>
              <section aria-labelledby="sum-open">
                <h4 id="sum-open" class="sum__heading">What we still don't know</h4>
                <ul class="sum__list">
                  @for (item of view.open_questions; track item.title) {
                    <li>
                      <ng-container
                        [ngTemplateOutlet]="point"
                        [ngTemplateOutletContext]="{ $implicit: item }"
                      />
                    </li>
                  }
                </ul>
              </section>
            </div>
          </div>

          <section aria-labelledby="sum-path">
            <h4 id="sum-path" class="sum__heading">How it unfolded</h4>
            <ol class="sum__path">
              @for (step of steps(); track step.order) {
                <li>
                  <button type="button" class="sum__step" (click)="openStep(step.order)">
                    <time [attr.datetime]="step.time">{{ shortTime(step.time) }}</time>
                    <strong>{{ step.plain }}</strong>
                    <span>{{ step.phase }}</span>
                  </button>
                </li>
              }
            </ol>
          </section>
        </article>

        <ng-template #decisions>
          @if (view.decisions.length) {
            <section class="sum__decide" aria-labelledby="sum-decide">
              <h4 id="sum-decide" class="sum__heading">Decisions needed from leadership</h4>
              <ul class="sum__list">
                @for (item of view.decisions; track item.title) {
                  <li>
                    <ng-container
                      [ngTemplateOutlet]="point"
                      [ngTemplateOutletContext]="{ $implicit: item }"
                    />
                  </li>
                }
              </ul>
            </section>
          }
        </ng-template>
      } @else {
        <app-empty-state
          title="No incident to summarise"
          detail="No events in this investigation are linked to an attack."
        />
      }
    </app-panel-shell>

    <ng-template #point let-item>
      <strong class="sum__point">{{ item.title }}</strong>
      <span class="sum__detail">{{ item.detail }}</span>
      @if (item.citations.length) {
        <span class="sum__cites">
          @for (cite of item.citations; track cite.ref_id) {
            <button type="button" class="sum__cite" (click)="openCite(cite, item)">
              {{ cite.ref_id }}
            </button>
          }
        </span>
      }
    </ng-template>
  `,
  styles: `
    :host {
      display: block;
      height: 100%;
      min-height: 0;
      container-type: inline-size;
      --sum-red: #ef7d7d;
      --sum-amber: #e0b04a;
      --sum-muted: color-mix(in srgb, var(--sb-color-text) 68%, transparent);
      --sum-line: color-mix(in srgb, var(--sb-color-text) 13%, transparent);
    }

    .sum {
      display: grid;
      gap: 1.15rem;
      padding: 0.9rem 1rem 1.25rem;
    }

    .sum ul,
    .sum ol {
      list-style: none;
      margin: 0;
      padding: 0;
    }

    .sum button {
      font: inherit;
      color: inherit;
      cursor: pointer;
    }

    .sum__top {
      --sev: var(--sum-amber);
      padding: 0.85rem 1rem 0.95rem;
      border-radius: var(--sb-radius);
      background: color-mix(in srgb, var(--sev) 11%, transparent);
    }

    .sum__top[data-severity='critical'],
    .sum__top[data-severity='high'] {
      --sev: var(--sum-red);
    }

    .sum__top[data-severity='low'] {
      --sev: var(--sb-color-accent);
    }

    .sum__verdict {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.4rem 0.7rem;
      margin: 0;
      font-size: 0.78rem;
      color: var(--sum-muted);
    }

    .sum__badge {
      padding: 0.16rem 0.6rem;
      border-radius: 4px;
      background: var(--sev);
      color: #1b1010;
      font-size: 0.8rem;
      font-weight: 700;
      text-transform: capitalize;
    }

    .sum__headline {
      margin: 0.55rem 0 0.4rem;
      font-family: var(--sb-font-display);
      font-size: 1.3rem;
      font-weight: 650;
      line-height: 1.25;
      text-wrap: balance;
    }

    .sum__text {
      margin: 0;
      font-size: calc(0.92rem - 1pt);
      line-height: 1.55;
      overflow-wrap: anywhere;
    }

    .sum__tiles {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 0.55rem;
    }

    .sum__tile {
      display: grid;
      gap: 0.1rem;
      width: 100%;
      height: 100%;
      align-content: start;
      padding: 0.6rem 0.75rem;
      border: 1px solid var(--sum-line);
      border-radius: var(--sb-radius);
      background: transparent;
      text-align: left;
    }

    .sum__tile strong {
      font-size: 1.35rem;
      font-weight: 650;
      line-height: 1.2;
    }

    .sum__tile span {
      font-size: 0.78rem;
      color: var(--sum-muted);
    }

    .sum__tile--warn strong {
      color: var(--sum-amber);
    }

    .sum__tile:hover,
    .sum__step:hover {
      border-color: var(--sb-color-accent);
    }

    .sum__heading {
      margin: 0 0 0.5rem;
      font-size: 0.92rem;
      font-weight: 650;
    }

    .sum__bar {
      display: flex;
      gap: 2px;
      height: 0.6rem;
      border-radius: 3px;
      overflow: hidden;
    }

    [data-part='linked'] {
      --part: var(--sum-red);
    }

    [data-part='flagged'] {
      --part: var(--sum-amber);
    }

    [data-part='clear'] {
      --part: color-mix(in srgb, var(--sb-color-text) 26%, transparent);
    }

    .sum__bar span {
      flex-basis: 0;
      background: var(--part);
    }

    .sum__legend {
      display: flex;
      flex-wrap: wrap;
      gap: 0.25rem 1.2rem;
      margin-top: 0.5rem !important;
      font-size: 0.82rem;
    }

    .sum__legend li::before {
      content: '';
      display: inline-block;
      width: 0.6rem;
      height: 0.6rem;
      margin-right: 0.4rem;
      border-radius: 2px;
      background: var(--part);
    }

    .sum__sources,
    .sum__note {
      margin: 0.45rem 0 0;
      font-size: 0.78rem;
      line-height: 1.45;
      color: var(--sum-muted);
    }

    .sum__cols {
      display: grid;
      grid-template-columns: minmax(0, 1.15fr) minmax(0, 1fr);
      gap: 1.15rem 1.6rem;
    }

    .sum__col {
      display: grid;
      align-content: start;
      gap: 1.15rem;
    }

    .sum__list {
      display: grid;
      gap: 0.7rem;
      counter-reset: step;
    }

    .sum__list li {
      display: grid;
      gap: 0.12rem;
      font-size: 0.84rem;
      line-height: 1.45;
    }

    .sum__list--steps li {
      position: relative;
      padding-left: 1.75rem;
      counter-increment: step;
    }

    .sum__list--steps li::before {
      content: counter(step);
      position: absolute;
      left: 0;
      top: 0.05rem;
      width: 1.2rem;
      height: 1.2rem;
      border-radius: 50%;
      background: var(--sb-color-accent);
      color: #08152b;
      font-size: 0.72rem;
      font-weight: 700;
      line-height: 1.2rem;
      text-align: center;
    }

    .sum__point {
      font-weight: 620;
      overflow-wrap: anywhere;
    }

    .sum__detail {
      color: var(--sum-muted);
      overflow-wrap: anywhere;
    }

    .sum__cites {
      display: flex;
      flex-wrap: wrap;
      gap: 0.15rem 0.55rem;
    }

    .sum .sum__cite {
      padding: 0;
      border: 0;
      background: none;
      color: var(--sb-color-accent);
      font-size: 0.75rem;
    }

    .sum__cite:hover {
      text-decoration: underline;
    }

    .sum button:focus-visible {
      outline: 2px solid var(--sb-color-accent);
      outline-offset: 2px;
    }

    .sum__decide {
      padding: 0.75rem 0.85rem;
      border: 1px solid color-mix(in srgb, var(--sum-amber) 45%, transparent);
      border-radius: var(--sb-radius);
    }

    .sum__path {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(10.5rem, 1fr));
      gap: 0.5rem;
    }

    .sum__step {
      display: grid;
      gap: 0.1rem;
      width: 100%;
      height: 100%;
      align-content: start;
      padding: 0.5rem 0.65rem;
      border: 1px solid var(--sum-line);
      border-radius: var(--sb-radius);
      background: transparent;
      text-align: left;
      font-size: 0.84rem !important;
    }

    .sum__step time,
    .sum__step span {
      font-size: 0.74rem;
      color: var(--sum-muted);
    }

    .sum__step strong {
      font-weight: 620;
    }

    @container (max-width: 620px) {
      .sum__cols {
        grid-template-columns: minmax(0, 1fr);
      }

      .sum__tiles {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
    }
  `,
})
export class SummaryPanelComponent {
  private readonly drawer = inject(CitationDrawerService);
  private readonly investigations = inject(InvestigationStore);

  readonly status = input<InvestigationStatus>('idle');
  readonly incident = input<IncidentDto | null>(null);
  /** CISO view: decisions come before the technical steps. */
  readonly leadership = input(false);
  readonly openTab = output<EvidenceStageTab>();

  readonly overview = computed(() => this.incident()?.overview ?? null);
  readonly systems = computed(() => this.countOf('host'));
  readonly accounts = computed(() => this.countOf('account'));

  /** Three groups that add up to every event in the pack. */
  readonly split = computed(() => {
    const view = this.overview();
    if (!view) {
      return [];
    }
    const { events_total, events_linked, events_flagged_unlinked } = view;
    return [
      { key: 'linked', count: events_linked, label: 'part of this attack' },
      {
        key: 'flagged',
        count: events_flagged_unlinked,
        label: 'flagged, not linked to it',
      },
      {
        key: 'clear',
        count: events_total - events_linked - events_flagged_unlinked,
        label: 'nothing flagged',
      },
    ];
  });

  readonly uploadLabel = computed(() => {
    const labels: Record<ExfiltrationDto['status'], string> = {
      confirmed: 'sent outside, confirmed',
      logged_uncorroborated: 'logged as sent out, not confirmed',
      not_observed: 'logged as sent out',
    };
    return labels[this.incident()?.exfiltration?.status ?? 'not_observed'];
  });

  readonly steps = computed(() =>
    (this.incident()?.timeline ?? [])
      .filter((entry) => entry.phase !== 'unmapped' && entry.citations.length)
      .map((entry) => ({
        order: entry.order,
        time: entry.citations.map((cite) => cite.timestamp).sort()[0]!,
        plain: plainPhase(entry.phase),
        phase: phaseTitle(entry.phase),
      })),
  );

  shortTime(iso: string): string {
    return formatSbDateShort(iso);
  }

  zoneTime(iso: string): string {
    return formatSbDateZone(iso);
  }

  sourceLabel(source: string): string {
    return formatSourceLabel(source) || source;
  }

  openCite(cite: Citation, item: OverviewPointDto): void {
    this.drawer.show(cite, item.title);
  }

  openStep(order: number): void {
    this.investigations.focusChronologyStep({ timelineOrder: order });
  }

  private countOf(kind: 'host' | 'account'): number {
    return (this.incident()?.blast_radius ?? []).filter((item) => item.kind === kind).length;
  }
}
