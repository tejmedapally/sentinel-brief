import { Component, computed, effect, inject, input, signal } from '@angular/core';

import { InvestigationsApi } from '../../../shared/api';
import type { LogEventDto, LogListDto, LogStatus } from '../../../shared/api';
import { formatSbDateTime } from '../../../shared/datetime';
import { formatSourceLabel, SOURCE_LEGEND } from '../../../shared/source';
import { CitationDrawerService, PanelShellComponent } from '../../../shared/ui';
import { EmptyStateComponent } from '../empty-state.component';
import { filterLogs, type LogSourceFilter, type LogStatusFilter } from '../logs-filter';
import { InvestigationStore, type InvestigationStatus } from '../investigation.store';

const STATUS_FILTERS: { id: LogStatusFilter; label: string }[] = [
  { id: 'all', label: 'All events' },
  { id: 'linked', label: 'Part of this attack' },
  { id: 'flagged', label: 'Flagged, not linked' },
  { id: 'clear', label: 'Nothing flagged' },
];

/** Every event in the pack, in time order, with search. */
@Component({
  selector: 'app-logs-panel',
  imports: [PanelShellComponent, EmptyStateComponent],
  template: `
    <app-panel-shell title="Evidence logs" [scrollBody]="false">
      @if (status() === 'building') {
        <app-empty-state
          title="Building investigation…"
          detail="The log list appears when the investigation is ready."
        />
      } @else if (error(); as err) {
        <app-empty-state title="Logs unavailable" [detail]="err" />
      } @else if (!list()) {
        <app-empty-state title="Loading logs…" detail="Reading every event in this pack." />
      } @else if (list(); as data) {
        <div class="logs">
          <div class="logs__bar">
            <label class="logs__search">
              <span>Search logs</span>
              <input
                type="search"
                placeholder="Event ID, host, account, or address"
                [value]="query()"
                (input)="query.set($any($event.target).value)"
              />
            </label>
            <p class="logs__count" role="status">
              {{ visible().length }} of {{ data.counts.total }} events
            </p>
          </div>

          <div class="logs__filters" role="group" aria-label="Event status">
            @for (item of statusFilters; track item.id) {
              <button
                type="button"
                class="logs__chip"
                [class.logs__chip--on]="statusFilter() === item.id"
                [attr.aria-pressed]="statusFilter() === item.id"
                (click)="statusFilter.set(item.id)"
              >
                {{ item.label }}
                <span>{{ countFor(item.id, data) }}</span>
              </button>
            }
          </div>

          <div class="logs__filters" role="group" aria-label="Log source">
            <button
              type="button"
              class="logs__chip"
              [class.logs__chip--on]="sourceFilter() === 'all'"
              [attr.aria-pressed]="sourceFilter() === 'all'"
              (click)="sourceFilter.set('all')"
            >
              All sources
            </button>
            @for (item of sources; track item.key) {
              <button
                type="button"
                class="logs__chip"
                [attr.data-source]="item.key"
                [class.logs__chip--on]="sourceFilter() === item.key"
                [attr.aria-pressed]="sourceFilter() === item.key"
                (click)="sourceFilter.set(item.key)"
              >
                {{ item.label }}
              </button>
            }
          </div>

          @if (!visible().length) {
            <app-empty-state
              title="No events match"
              detail="Clear the search or choose another filter."
            />
          } @else {
            <ul class="logs__list">
              @for (row of visible(); track row.event_id) {
                <li>
                  <button type="button" class="logs__row" (click)="open(row)">
                    <span class="logs__when">{{ when(row.timestamp) }}</span>
                    <span class="logs__id">{{ row.event_id }}</span>
                    <span class="logs__source" [attr.data-source]="row.source_type">
                      {{ sourceLabel(row.source_type) }}
                    </span>
                    <span class="logs__what">
                      <strong>{{ row.event_name }}</strong>
                      <span>{{ place(row) }}</span>
                    </span>
                    <span class="logs__status" [attr.data-status]="row.status">
                      {{ statusLabel(row.status) }}
                    </span>
                  </button>
                </li>
              }
            </ul>
          }
        </div>
      }
    </app-panel-shell>
  `,
  styles: `
    :host {
      display: block;
      height: 100%;
      min-height: 0;
    }
    .logs {
      display: flex;
      flex-direction: column;
      height: 100%;
      min-height: 0;
      padding: 0.7rem 0.75rem 0.6rem;
      gap: 0.55rem;
    }
    .logs__bar {
      display: flex;
      flex-wrap: wrap;
      align-items: end;
      justify-content: space-between;
      gap: 0.5rem 1rem;
    }
    .logs__search {
      display: grid;
      gap: 0.2rem;
      flex: 1 1 16rem;
      font-size: 0.72rem;
      color: color-mix(in srgb, var(--sb-color-text) 70%, transparent);
    }
    .logs__search input {
      padding: 0.45rem 0.6rem;
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 18%, transparent);
      background: color-mix(in srgb, var(--sb-color-bg) 70%, black);
      color: var(--sb-color-text);
      font: inherit;
      font-size: 0.84rem;
    }
    .logs__search input:focus {
      outline: 2px solid color-mix(in srgb, var(--sb-color-accent) 70%, transparent);
      outline-offset: 1px;
    }
    .logs__count {
      margin: 0;
      font-size: 0.75rem;
      color: color-mix(in srgb, var(--sb-color-text) 68%, transparent);
    }
    .logs__filters {
      display: flex;
      flex-wrap: wrap;
      gap: 0.35rem;
    }
    .logs__chip {
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
      padding: 0.28rem 0.55rem;
      border-radius: 999px;
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 16%, transparent);
      background: transparent;
      color: inherit;
      font: inherit;
      font-size: 0.72rem;
      cursor: pointer;
    }
    .logs__chip span {
      color: color-mix(in srgb, var(--sb-color-text) 62%, transparent);
      font-variant-numeric: tabular-nums;
    }
    .logs__chip--on {
      border-color: var(--sb-color-accent);
      background: var(--sb-color-accent);
      color: #08152b;
      font-weight: 700;
    }
    .logs__chip--on span {
      color: #08152b;
    }
    .logs__chip[data-source].logs__chip--on {
      border-color: var(--sb-source, var(--sb-color-accent));
      background: color-mix(in srgb, var(--sb-source, var(--sb-color-accent)) 22%, transparent);
      color: var(--sb-color-text);
    }
    .logs__list {
      list-style: none;
      margin: 0;
      padding: 0;
      overflow: auto;
      min-height: 0;
      display: grid;
      gap: 0.3rem;
    }
    .logs__row {
      width: 100%;
      display: grid;
      grid-template-columns: 8.4rem 5.4rem 4.6rem minmax(0, 1fr) 8.6rem;
      gap: 0.45rem;
      align-items: center;
      padding: 0.42rem 0.5rem;
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 10%, transparent);
      background: color-mix(in srgb, var(--sb-color-bg) 45%, transparent);
      color: inherit;
      font: inherit;
      text-align: left;
      cursor: pointer;
    }
    .logs__row:hover {
      border-color: color-mix(in srgb, var(--sb-color-accent) 45%, transparent);
    }
    .logs__when,
    .logs__id,
    .logs__source,
    .logs__status {
      font-size: 0.72rem;
    }
    .logs__id {
      font-weight: 700;
      font-variant-numeric: tabular-nums;
    }
    .logs__source {
      color: var(--sb-source, var(--sb-color-text));
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }
    .logs__what {
      display: grid;
      min-width: 0;
      font-size: 0.78rem;
    }
    .logs__what span {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      color: color-mix(in srgb, var(--sb-color-text) 68%, transparent);
    }
    .logs__status[data-status='linked'] {
      color: #f0b4b4;
    }
    .logs__status[data-status='flagged'] {
      color: #e0b45a;
    }
    .logs__status[data-status='clear'] {
      color: color-mix(in srgb, var(--sb-color-text) 58%, transparent);
    }
    @media (max-width: 960px) {
      .logs__row {
        grid-template-columns: 1fr 1fr;
      }
    }
  `,
})
export class LogsPanelComponent {
  private readonly api = inject(InvestigationsApi);
  private readonly drawer = inject(CitationDrawerService);
  private readonly investigations = inject(InvestigationStore);

  readonly status = input.required<InvestigationStatus>();
  readonly statusFilters = STATUS_FILTERS;
  readonly sources = SOURCE_LEGEND;

  readonly list = signal<LogListDto | null>(null);
  readonly error = signal<string | null>(null);
  readonly query = signal('');
  readonly statusFilter = signal<LogStatusFilter>('all');
  readonly sourceFilter = signal<LogSourceFilter>('all');

  readonly visible = computed(() =>
    filterLogs(
      this.list()?.events ?? [],
      this.query(),
      this.statusFilter(),
      this.sourceFilter(),
    ),
  );

  constructor() {
    effect(() => {
      const ready = this.status() === 'ready';
      const pack = this.investigations.selectedPack();
      const epoch = this.investigations.packEpoch();
      if (!ready || !pack) {
        return;
      }
      void epoch;
      this.error.set(null);
      this.api.listEvents().subscribe({
        next: (data) => this.list.set(data),
        error: () => this.error.set('The event list could not be loaded. Use Refresh to try again.'),
      });
    });
  }

  countFor(id: LogStatusFilter, data: LogListDto): number {
    if (id === 'all') {
      return data.counts.total;
    }
    return data.counts[id];
  }

  when(iso: string): string {
    return formatSbDateTime(iso);
  }

  sourceLabel(source: string): string {
    return formatSourceLabel(source);
  }

  place(row: LogEventDto): string {
    return [row.host, row.account, row.detail].filter(Boolean).join(' · ');
  }

  statusLabel(status: LogStatus): string {
    switch (status) {
      case 'linked':
        return 'Part of this attack';
      case 'flagged':
        return 'Flagged, not linked';
      case 'clear':
        return 'Nothing flagged';
    }
  }

  open(row: LogEventDto): void {
    this.drawer.lookUp(row.event_id);
  }
}
