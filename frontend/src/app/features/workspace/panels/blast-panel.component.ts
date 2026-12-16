import { DatePipe } from '@angular/common';
import {
  Component,
  DestroyRef,
  computed,
  effect,
  inject,
  input,
  output,
  signal,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { forkJoin, of } from 'rxjs';
import { catchError, finalize, map } from 'rxjs/operators';

import { InvestigationsApi } from '../../../shared/api/investigations.api';
import type {
  BlastRadiusItemDto,
  Citation,
  EvidenceEventDto,
} from '../../../shared/api';
import { SB_DATE_TIME } from '../../../shared/datetime';
import {
  formatSourceLabel,
  normalizeSourceKey,
} from '../../../shared/source';
import {
  CitationDrawerService,
  CiteChipComponent,
  PanelShellComponent,
} from '../../../shared/ui';
import {
  InvestigationStore,
  type InvestigationStatus,
} from '../investigation.store';
import { EmptyStateComponent } from '../empty-state.component';

interface EntityTimelineEvent {
  citation: Citation;
  event: EvidenceEventDto | null;
  label: string;
  detail: string | null;
  source: string | null;
  fields: { key: string; value: string }[];
}

@Component({
  selector: 'app-blast-panel',
  imports: [
    PanelShellComponent,
    EmptyStateComponent,
    CiteChipComponent,
    DatePipe,
  ],
  template: `
    <app-panel-shell
      title="Blast radius"
      panelId="blast_radius"
      [maximized]="maximized()"
      [compact]="compact()"
      [scrollBody]="false"
      (maximizeToggle)="maximizeToggle.emit()"
    >
      @if (status() === 'building') {
        <app-empty-state
          title="Building investigation…"
          detail="Hosts and accounts appear after correlation."
        />
      } @else if (status() === 'empty') {
        <app-empty-state
          title="No blast radius for this window"
          detail="Widen the focus window or Refresh after evidence is available."
        />
      } @else if (!items().length) {
        <app-empty-state
          title="No hosts or accounts yet"
          detail="Blast-radius entities appear here after correlation."
        />
      } @else {
        <div class="blast">
          <aside class="blast__spine" aria-label="Blast-radius entities">
            @if (hosts().length) {
              <section class="blast__group">
                <h3 class="blast__label">
                  Hosts <span class="blast__n">{{ hosts().length }}</span>
                </h3>
                <ul class="blast__list" role="listbox" aria-label="Hosts">
                  @for (item of hosts(); track item.value) {
                    <li>
                      <button
                        type="button"
                        class="blast__item"
                        role="option"
                        [class.blast__item--active]="isSelected(item)"
                        [class.blast__item--pad]="hasPad(item)"
                        [attr.aria-selected]="isSelected(item)"
                        (click)="selectEntity(item)"
                      >
                        <span class="blast__item-name">{{ item.value }}</span>
                        <span class="blast__item-meta"
                          >{{ item.citations.length }} evt</span
                        >
                      </button>
                    </li>
                  }
                </ul>
              </section>
            }
            @if (accounts().length) {
              <section class="blast__group">
                <h3 class="blast__label">
                  Accounts <span class="blast__n">{{ accounts().length }}</span>
                </h3>
                <ul class="blast__list" role="listbox" aria-label="Accounts">
                  @for (item of accounts(); track item.value) {
                    <li>
                      <button
                        type="button"
                        class="blast__item"
                        role="option"
                        [class.blast__item--active]="isSelected(item)"
                        [class.blast__item--pad]="hasPad(item)"
                        [attr.aria-selected]="isSelected(item)"
                        (click)="selectEntity(item)"
                      >
                        <span class="blast__item-name">{{ item.value }}</span>
                        <span class="blast__item-meta"
                          >{{ item.citations.length }} evt</span
                        >
                      </button>
                    </li>
                  }
                </ul>
              </section>
            }
          </aside>

          <section
            class="blast__detail"
            aria-label="Entity activity timeline"
          >
            @if (selectedItem(); as item) {
              <header class="blast__detail-head">
                <p class="blast__kind">{{ item.kind }}</p>
                <h4 class="blast__detail-title">{{ item.value }}</h4>
                <p class="blast__detail-sub">
                  {{ item.citations.length }} SIEM event(s) · chronological
                </p>
              </header>

              @if (loading()) {
                <p class="blast__muted">Loading events…</p>
              } @else if (error()) {
                <p class="blast__muted">{{ error() }}</p>
              } @else if (!events().length) {
                <p class="blast__muted">No events resolved for this entity.</p>
              } @else {
                <ol class="blast__track">
                  @for (row of events(); track row.citation.ref_id; let i = $index) {
                    <li class="blast__step" [style.--step-i]="i">
                      <div class="blast__step-main">
                        <div class="blast__step-meta">
                          <time [attr.datetime]="row.citation.timestamp">
                            {{
                              row.citation.timestamp | date: dateTimeFmt
                            }}
                          </time>
                          <app-cite-chip
                            [citation]="row.citation"
                            (activated)="openCite($event)"
                          />
                          @if (row.source) {
                            <span
                              class="blast__source"
                              [attr.data-source]="sourceKey(row.source)"
                              >{{ sourceLabel(row.source) }}</span
                            >
                          }
                        </div>
                        <p class="blast__step-label">{{ row.label }}</p>
                      </div>
                      <div class="blast__step-side">
                        @if (visibleFields(row.fields).length) {
                          <dl class="blast__fields">
                            @for (
                              field of visibleFields(row.fields);
                              track field.key
                            ) {
                              <div class="blast__field">
                                <dt>{{ field.key }}</dt>
                                <dd>{{ field.value }}</dd>
                              </div>
                            }
                          </dl>
                        } @else {
                          <p class="blast__step-detail">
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
            } @else {
              <p class="blast__muted">Select a host or account.</p>
            }
          </section>
        </div>
      }
    </app-panel-shell>
  `,
  styles: `
    :host {
      display: flex;
      flex-direction: column;
      height: 100%;
      min-height: 0;
      overflow: hidden;
    }

    .blast {
      flex: 1 1 auto;
      min-height: 0;
      display: grid;
      grid-template-columns: minmax(10rem, 32%) minmax(0, 1fr);
      gap: var(--sb-space-2);
      padding: var(--sb-space-2);
      align-items: stretch;
      overflow: hidden;
    }

    .blast__spine,
    .blast__detail {
      min-height: 0;
      min-width: 0;
      overflow: auto;
    }

    .blast__spine {
      display: grid;
      gap: 0.75rem;
      align-content: start;
      padding-right: 0.25rem;
      border-right: 1px solid
        color-mix(in srgb, var(--sb-color-text) 12%, transparent);
    }

    .blast__group {
      display: grid;
      gap: 0.3rem;
    }

    .blast__label {
      margin: 0;
      font-size: 0.68rem;
      font-weight: 650;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: var(--sb-color-accent);
      display: flex;
      align-items: baseline;
      gap: 0.35rem;
    }

    .blast__n {
      font-variant-numeric: tabular-nums;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
      letter-spacing: 0;
      text-transform: none;
      font-weight: 500;
    }

    .blast__list {
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      gap: 0.2rem;
    }

    .blast__item {
      width: 100%;
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 0.4rem;
      margin: 0;
      padding: 0.4rem 0.5rem;
      border: 1px solid transparent;
      border-radius: var(--sb-radius);
      background: transparent;
      color: inherit;
      font: inherit;
      font-size: 0.82rem;
      text-align: left;
      cursor: pointer;
    }

    .blast__item:hover {
      background: color-mix(in srgb, var(--sb-color-accent) 8%, transparent);
    }

    .blast__item--active {
      border-color: color-mix(in srgb, var(--sb-color-accent) 40%, transparent);
      background: color-mix(in srgb, var(--sb-color-accent) 14%, transparent);
    }

    .blast__item--pad {
      border-style: dashed;
    }

    .blast__item-name {
      font-weight: 600;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .blast__item-meta {
      flex: 0 0 auto;
      font-size: 0.65rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }

    .blast__detail {
      display: grid;
      gap: 0.65rem;
      align-content: start;
      padding: 0.15rem 0.35rem 0.35rem 0.5rem;
    }

    .blast__detail-head {
      padding-bottom: 0.45rem;
      border-bottom: 1px solid
        color-mix(in srgb, var(--sb-color-text) 12%, transparent);
    }

    .blast__kind {
      margin: 0 0 0.15rem;
      font-size: 0.65rem;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: var(--sb-color-accent);
    }

    .blast__detail-title {
      margin: 0;
      font-size: 1rem;
      font-weight: 650;
      line-height: 1.25;
    }

    .blast__detail-sub {
      margin: 0.25rem 0 0;
      font-size: 0.72rem;
      color: color-mix(in srgb, var(--sb-color-text) 58%, transparent);
    }

    .blast__muted {
      margin: 0;
      font-size: 0.82rem;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }

    .blast__track {
      list-style: none;
      margin: 0;
      padding: 0 0 0 0.7rem;
      display: grid;
      gap: 0.55rem;
      border-left: 2px solid
        color-mix(in srgb, var(--sb-color-accent) 40%, transparent);
    }

    .blast__step {
      display: grid;
      grid-template-columns: minmax(11rem, 0.42fr) minmax(0, 1fr);
      gap: 0.65rem 1rem;
      padding: 0.35rem 0.35rem 0.45rem 0.6rem;
      border-radius: var(--sb-radius);
      animation: blast-in 240ms ease both;
      animation-delay: calc(var(--step-i, 0) * 30ms);
    }

    .blast__step:hover {
      background: color-mix(in srgb, var(--sb-color-accent) 6%, transparent);
    }

    .blast__step-main {
      min-width: 0;
    }

    .blast__step-side {
      min-width: 0;
    }

    .blast__step-meta {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.4rem;
      margin-bottom: 0.2rem;
      font-size: 0.7rem;
      font-variant-numeric: tabular-nums;
      color: color-mix(in srgb, var(--sb-color-text) 58%, transparent);
    }

    .blast__source {
      font-size: 0.65rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: var(--sb-source, color-mix(in srgb, var(--sb-color-accent) 75%, white));
      font-weight: 650;
    }

    .blast__step-label {
      margin: 0;
      font-size: 0.9rem;
      font-weight: 600;
      line-height: 1.3;
    }

    .blast__fields {
      margin: 0;
      display: grid;
      gap: 0.18rem;
    }

    .blast__field {
      display: grid;
      grid-template-columns: minmax(5rem, 0.35fr) minmax(0, 1fr);
      gap: 0.3rem 0.5rem;
      font-size: 0.72rem;
      line-height: 1.35;
    }

    .blast__field dt {
      margin: 0;
      color: color-mix(in srgb, var(--sb-color-text) 50%, transparent);
      font-weight: 500;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .blast__field dd {
      margin: 0;
      color: color-mix(in srgb, var(--sb-color-text) 90%, transparent);
      overflow-wrap: anywhere;
      word-break: break-word;
    }

    .blast__step-detail {
      margin: 0;
      font-size: 0.76rem;
      line-height: 1.35;
      color: color-mix(in srgb, var(--sb-color-text) 65%, transparent);
      word-break: break-word;
    }

    @media (max-width: 720px) {
      .blast__step {
        grid-template-columns: 1fr;
      }
    }

    @keyframes blast-in {
      from {
        opacity: 0;
        transform: translateY(0.25rem);
      }
      to {
        opacity: 1;
        transform: translateY(0);
      }
    }

    @media (max-width: 720px) {
      .blast {
        grid-template-columns: 1fr;
        grid-template-rows: auto minmax(0, 1fr);
      }

      .blast__spine {
        border-right: none;
        border-bottom: 1px solid
          color-mix(in srgb, var(--sb-color-text) 12%, transparent);
        padding-right: 0;
        padding-bottom: 0.45rem;
        max-height: 10rem;
      }
    }

    @media (prefers-reduced-motion: reduce) {
      .blast__step {
        animation: none;
      }
    }
  `,
})
export class BlastPanelComponent {
  private readonly drawer = inject(CitationDrawerService);
  private readonly api = inject(InvestigationsApi);
  private readonly destroyRef = inject(DestroyRef);

  readonly status = input<InvestigationStatus>('idle');
  readonly items = input<BlastRadiusItemDto[]>([]);
  readonly maximized = input(false);
  readonly compact = input(false);
  readonly maximizeToggle = output<void>();
  readonly dateTimeFmt = SB_DATE_TIME;

  readonly selectedKey = signal<string | null>(null);
  readonly loading = signal(false);
  readonly error = signal<string | null>(null);
  readonly events = signal<EntityTimelineEvent[]>([]);

  private readonly cache = new Map<string, EntityTimelineEvent[]>();
  private readonly lastEntityEpoch = signal(0);
  private readonly investigations = inject(InvestigationStore);

  readonly hosts = computed(() =>
    this.items().filter((i) => i.kind === 'host'),
  );

  readonly accounts = computed(() =>
    this.items().filter((i) => i.kind === 'account'),
  );

  readonly selectedItem = computed(() => {
    const key = this.selectedKey();
    const all = this.items();
    if (!all.length) {
      return null;
    }
    if (key) {
      const found = all.find((i) => this.entityKey(i) === key);
      if (found) {
        return found;
      }
    }
    return this.hosts()[0] ?? this.accounts()[0] ?? null;
  });

  constructor() {
    effect(() => {
      const items = this.items();
      if (!items.length) {
        this.selectedKey.set(null);
        this.events.set([]);
        return;
      }
      const focused = this.investigations.entityFocus();
      if (focused && (focused.kind === 'host' || focused.kind === 'account')) {
        const key = `${focused.kind}:${focused.id}`;
        if (items.some((i) => this.entityKey(i) === key)) {
          this.selectedKey.set(key);
          return;
        }
      }
      const key = this.selectedKey();
      const stillThere =
        key !== null && items.some((i) => this.entityKey(i) === key);
      if (!stillThere) {
        const first = this.hosts()[0] ?? this.accounts()[0] ?? null;
        this.selectedKey.set(first ? this.entityKey(first) : null);
      }
    });

    effect(() => {
      const target = this.investigations.entityFocus();
      if (!target || (target.kind !== 'host' && target.kind !== 'account')) {
        return;
      }
      if (target.epoch === this.lastEntityEpoch()) {
        return;
      }
      this.lastEntityEpoch.set(target.epoch);
      this.selectedKey.set(`${target.kind}:${target.id}`);
    });

    effect(() => {
      const item = this.selectedItem();
      if (!item) {
        this.events.set([]);
        this.error.set(null);
        this.loading.set(false);
        return;
      }
      this.loadEvents(item);
    });
  }

  entityKey(item: BlastRadiusItemDto): string {
    return `${item.kind}:${item.value}`;
  }

  isSelected(item: BlastRadiusItemDto): boolean {
    const selected = this.selectedItem();
    return !!selected && this.entityKey(selected) === this.entityKey(item);
  }

  hasPad(item: BlastRadiusItemDto): boolean {
    return item.citations.some((c) => c.in_context_pad);
  }

  selectEntity(item: BlastRadiusItemDto): void {
    this.selectedKey.set(this.entityKey(item));
  }

  openCite(cite: Citation): void {
    this.drawer.show(cite, 'Blast-radius citation');
  }

  sourceKey(raw: string | null | undefined): string | null {
    return normalizeSourceKey(raw);
  }

  sourceLabel(raw: string | null | undefined): string {
    return formatSourceLabel(raw) || raw || '';
  }

  readonly fieldLimit = computed(() => (this.compact() ? 6 : 12));

  visibleFields(
    fields: { key: string; value: string }[] | undefined,
  ): { key: string; value: string }[] {
    return (fields ?? []).slice(0, this.fieldLimit());
  }

  private loadEvents(item: BlastRadiusItemDto): void {
    const key = this.entityKey(item);
    const cached = this.cache.get(key);
    // Reuse cache only when rows already carry inline field details.
    if (cached?.every((row) => Array.isArray(row.fields))) {
      this.events.set(cached);
      this.error.set(null);
      this.loading.set(false);
      return;
    }

    const citations = [...item.citations].sort((a, b) =>
      a.timestamp.localeCompare(b.timestamp),
    );
    if (!citations.length) {
      this.events.set([]);
      this.error.set(null);
      this.loading.set(false);
      return;
    }

    this.loading.set(true);
    this.error.set(null);
    this.events.set([]);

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
        finalize(() => this.loading.set(false)),
      )
      .subscribe({
        next: (rows) => {
          const ordered = [...rows].sort((a, b) =>
            a.citation.timestamp.localeCompare(b.citation.timestamp),
          );
          this.cache.set(key, ordered);
          if (this.entityKey(this.selectedItem()!) === key) {
            this.events.set(ordered);
          }
        },
        error: () => {
          if (this.selectedItem() && this.entityKey(this.selectedItem()!) === key) {
            this.error.set('Could not load event timeline.');
          }
        },
      });
  }

  private toRow(
    citation: Citation,
    event: EvidenceEventDto | null,
  ): EntityTimelineEvent {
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
    // Include any remaining SIEM fields so details are never hidden.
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
