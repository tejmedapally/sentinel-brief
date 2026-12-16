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
  AttackTechniqueRef,
  Citation,
  EvidenceEventDto,
  FindingDto,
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
  TechniqueChipComponent,
} from '../../../shared/ui';
import {
  InvestigationStore,
  type InvestigationStatus,
} from '../investigation.store';
import { EmptyStateComponent } from '../empty-state.component';

interface TechniqueEntry {
  technique: AttackTechniqueRef;
  citations: Citation[];
  findingTitles: string[];
}

interface TechniqueTimelineEvent {
  citation: Citation;
  event: EvidenceEventDto | null;
  label: string;
  detail: string | null;
  source: string | null;
  fields: { key: string; value: string }[];
}

@Component({
  selector: 'app-attack-panel',
  imports: [
    PanelShellComponent,
    EmptyStateComponent,
    CiteChipComponent,
    TechniqueChipComponent,
    DatePipe,
  ],
  template: `
    <app-panel-shell
      title="MITRE ATT&CK Enterprise"
      panelId="attack"
      [maximized]="maximized()"
      [compact]="compact()"
      [scrollBody]="false"
      (maximizeToggle)="maximizeToggle.emit()"
    >
      @if (status() === 'building') {
        <app-empty-state
          title="Building investigation…"
          detail="Technique mappings appear after correlation."
        />
      } @else if (status() === 'empty') {
        <app-empty-state
          title="No techniques for this window"
          detail="Widen the focus window or Refresh after evidence is available."
        />
      } @else if (!techniques().length) {
        <app-empty-state
          title="No techniques mapped yet"
          detail="Click Refresh to rebuild so ATT&CK mapping runs on the active incident."
        />
      } @else {
        <div class="atk">
          <aside class="atk__spine" aria-label="ATT&CK techniques">
            <ul class="atk__list" role="listbox" aria-label="Techniques">
              @for (entry of techniques(); track entry.technique.technique_id) {
                <li>
                  <button
                    type="button"
                    class="atk__item"
                    role="option"
                    [class.atk__item--active]="isSelected(entry)"
                    [attr.aria-selected]="isSelected(entry)"
                    (click)="selectTechnique(entry)"
                  >
                    <span class="atk__item-main">
                      <span class="atk__item-id">{{
                        entry.technique.technique_id
                      }}</span>
                      <span class="atk__item-name">{{
                        entry.technique.name
                      }}</span>
                    </span>
                    <span class="atk__item-meta">
                      <span
                        class="atk__ev"
                        [attr.data-ev]="entry.technique.evidencing"
                        >{{ entry.technique.evidencing }}</span
                      >
                      <span class="atk__n"
                        >{{ entry.citations.length }} evt</span
                      >
                    </span>
                  </button>
                </li>
              }
            </ul>
          </aside>

          <section
            class="atk__detail"
            aria-label="Technique evidence timeline"
          >
            @if (selectedEntry(); as entry) {
              <header class="atk__detail-head">
                <p class="atk__kind">ATT&amp;CK technique</p>
                <h4 class="atk__detail-title">
                  <app-technique-chip
                    [technique]="entry.technique"
                    [showName]="true"
                  />
                </h4>
                <p class="atk__detail-sub">
                  {{ entry.citations.length }} SIEM event(s) · chronological
                  @if (entry.findingTitles.length) {
                    · via {{ entry.findingTitles.join(', ') }}
                  }
                </p>
              </header>

              @if (loading()) {
                <p class="atk__muted">Loading events…</p>
              } @else if (error()) {
                <p class="atk__muted">{{ error() }}</p>
              } @else if (!events().length) {
                <p class="atk__muted">
                  No events resolved for this technique.
                </p>
              } @else {
                <ol class="atk__track">
                  @for (
                    row of events();
                    track row.citation.ref_id;
                    let i = $index
                  ) {
                    <li class="atk__step" [style.--step-i]="i">
                      <div class="atk__step-main">
                        <div class="atk__step-meta">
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
                              class="atk__source"
                              [attr.data-source]="sourceKey(row.source)"
                              >{{ sourceLabel(row.source) }}</span
                            >
                          }
                        </div>
                        <p class="atk__step-label">{{ row.label }}</p>
                      </div>
                      <div class="atk__step-side">
                        @if (visibleFields(row.fields).length) {
                          <dl class="atk__fields">
                            @for (
                              field of visibleFields(row.fields);
                              track field.key
                            ) {
                              <div class="atk__field">
                                <dt>{{ field.key }}</dt>
                                <dd>{{ field.value }}</dd>
                              </div>
                            }
                          </dl>
                        } @else {
                          <p class="atk__step-detail">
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
              <p class="atk__muted">Select a technique.</p>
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

    .atk {
      flex: 1 1 auto;
      min-height: 0;
      display: grid;
      grid-template-columns: minmax(11rem, 34%) minmax(0, 1fr);
      gap: var(--sb-space-2);
      padding: var(--sb-space-2);
      align-items: stretch;
      overflow: hidden;
    }

    .atk__spine,
    .atk__detail {
      min-height: 0;
      min-width: 0;
      overflow: auto;
    }

    .atk__spine {
      padding-right: 0.25rem;
      border-right: 1px solid
        color-mix(in srgb, var(--sb-color-text) 12%, transparent);
    }

    .atk__list {
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      gap: 0.2rem;
    }

    .atk__item {
      width: 100%;
      display: grid;
      gap: 0.25rem;
      margin: 0;
      padding: 0.45rem 0.5rem;
      border: 1px solid transparent;
      border-radius: var(--sb-radius);
      background: transparent;
      color: inherit;
      font: inherit;
      text-align: left;
      cursor: pointer;
    }

    .atk__item:hover {
      background: color-mix(in srgb, var(--sb-color-accent) 8%, transparent);
    }

    .atk__item--active {
      border-color: color-mix(in srgb, var(--sb-color-accent) 40%, transparent);
      background: color-mix(in srgb, var(--sb-color-accent) 14%, transparent);
    }

    .atk__item-main {
      display: grid;
      gap: 0.1rem;
      min-width: 0;
    }

    .atk__item-id {
      font-size: 0.72rem;
      font-weight: 650;
      letter-spacing: 0.04em;
      color: var(--sb-color-accent);
    }

    .atk__item-name {
      font-size: 0.82rem;
      font-weight: 600;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .atk__item-meta {
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 0.4rem;
      font-size: 0.65rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
    }

    .atk__ev[data-ev='direct'] {
      color: color-mix(in srgb, var(--sb-color-accent) 80%, white);
    }

    .atk__ev[data-ev='inferred'] {
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }

    .atk__n {
      font-variant-numeric: tabular-nums;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }

    .atk__detail {
      display: grid;
      gap: 0.65rem;
      align-content: start;
      padding: 0.15rem 0.35rem 0.35rem 0.5rem;
    }

    .atk__detail-head {
      padding-bottom: 0.45rem;
      border-bottom: 1px solid
        color-mix(in srgb, var(--sb-color-text) 12%, transparent);
    }

    .atk__kind {
      margin: 0 0 0.15rem;
      font-size: 0.65rem;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: var(--sb-color-accent);
    }

    .atk__detail-title {
      margin: 0;
      font-size: 1rem;
      font-weight: 650;
      line-height: 1.35;
    }

    .atk__detail-sub {
      margin: 0.35rem 0 0;
      font-size: 0.72rem;
      color: color-mix(in srgb, var(--sb-color-text) 58%, transparent);
    }

    .atk__muted {
      margin: 0;
      font-size: 0.82rem;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }

    .atk__track {
      list-style: none;
      margin: 0;
      padding: 0 0 0 0.7rem;
      display: grid;
      gap: 0.55rem;
      border-left: 2px solid
        color-mix(in srgb, var(--sb-color-accent) 40%, transparent);
    }

    .atk__step {
      display: grid;
      grid-template-columns: minmax(11rem, 0.42fr) minmax(0, 1fr);
      gap: 0.65rem 1rem;
      padding: 0.35rem 0.35rem 0.45rem 0.6rem;
      border-radius: var(--sb-radius);
      animation: atk-in 240ms ease both;
      animation-delay: calc(var(--step-i, 0) * 30ms);
    }

    .atk__step:hover {
      background: color-mix(in srgb, var(--sb-color-accent) 6%, transparent);
    }

    .atk__step-main,
    .atk__step-side {
      min-width: 0;
    }

    .atk__step-meta {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.4rem;
      margin-bottom: 0.2rem;
      font-size: 0.7rem;
      font-variant-numeric: tabular-nums;
      color: color-mix(in srgb, var(--sb-color-text) 58%, transparent);
    }

    .atk__source {
      font-size: 0.65rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: var(--sb-source, color-mix(in srgb, var(--sb-color-accent) 75%, white));
      font-weight: 650;
    }

    .atk__step-label {
      margin: 0;
      font-size: 0.88rem;
      font-weight: 600;
      line-height: 1.3;
    }

    .atk__step-detail {
      margin: 0;
      font-size: 0.78rem;
      color: color-mix(in srgb, var(--sb-color-text) 65%, transparent);
    }

    .atk__fields {
      margin: 0;
      display: grid;
      gap: 0.2rem;
    }

    .atk__field {
      display: grid;
      grid-template-columns: minmax(5.5rem, 0.35fr) minmax(0, 1fr);
      gap: 0.35rem 0.55rem;
      font-size: 0.74rem;
      line-height: 1.35;
    }

    .atk__field dt {
      margin: 0;
      color: color-mix(in srgb, var(--sb-color-text) 50%, transparent);
      font-weight: 500;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .atk__field dd {
      margin: 0;
      color: color-mix(in srgb, var(--sb-color-text) 90%, transparent);
      overflow-wrap: anywhere;
      word-break: break-word;
    }

    @keyframes atk-in {
      from {
        opacity: 0;
        transform: translateY(4px);
      }
      to {
        opacity: 1;
        transform: none;
      }
    }

    @media (max-width: 720px) {
      .atk {
        grid-template-columns: 1fr;
        grid-template-rows: minmax(8rem, 32%) minmax(0, 1fr);
      }

      .atk__spine {
        border-right: none;
        border-bottom: 1px solid
          color-mix(in srgb, var(--sb-color-text) 12%, transparent);
        padding-right: 0;
        padding-bottom: 0.35rem;
      }

      .atk__step {
        grid-template-columns: 1fr;
      }
    }
  `,
})
export class AttackPanelComponent {
  private readonly drawer = inject(CitationDrawerService);
  private readonly api = inject(InvestigationsApi);
  private readonly destroyRef = inject(DestroyRef);

  readonly status = input<InvestigationStatus>('idle');
  readonly findings = input<FindingDto[]>([]);
  readonly maximized = input(false);
  readonly compact = input(false);
  readonly maximizeToggle = output<void>();
  readonly dateTimeFmt = SB_DATE_TIME;

  readonly selectedId = signal<string | null>(null);
  readonly loading = signal(false);
  readonly error = signal<string | null>(null);
  readonly events = signal<TechniqueTimelineEvent[]>([]);

  private readonly cache = new Map<string, TechniqueTimelineEvent[]>();
  private readonly lastEntityEpoch = signal(0);
  private readonly investigations = inject(InvestigationStore);

  readonly techniques = computed<TechniqueEntry[]>(() => {
    const best = new Map<
      string,
      {
        technique: AttackTechniqueRef;
        cites: Map<string, Citation>;
        titles: Set<string>;
      }
    >();

    for (const finding of this.findings()) {
      for (const tech of finding.attack_techniques ?? []) {
        let row = best.get(tech.technique_id);
        if (!row) {
          row = {
            technique: tech,
            cites: new Map(),
            titles: new Set(),
          };
          best.set(tech.technique_id, row);
        } else if (
          row.technique.evidencing === 'inferred' &&
          tech.evidencing === 'direct'
        ) {
          row.technique = tech;
        }
        if (finding.title) {
          row.titles.add(finding.title);
        }
        for (const cite of finding.citations ?? []) {
          row.cites.set(`${cite.ref_type}:${cite.ref_id}`, cite);
        }
      }
    }

    return [...best.values()]
      .map((row) => ({
        technique: row.technique,
        citations: [...row.cites.values()].sort((a, b) =>
          a.timestamp.localeCompare(b.timestamp),
        ),
        findingTitles: [...row.titles],
      }))
      .sort((a, b) =>
        a.technique.technique_id.localeCompare(b.technique.technique_id),
      );
  });

  readonly selectedEntry = computed(() => {
    const list = this.techniques();
    if (!list.length) {
      return null;
    }
    const id = this.selectedId();
    if (id) {
      const found = list.find((e) => e.technique.technique_id === id);
      if (found) {
        return found;
      }
    }
    return list[0] ?? null;
  });

  constructor() {
    effect(() => {
      const list = this.techniques();
      if (!list.length) {
        this.selectedId.set(null);
        this.events.set([]);
        return;
      }
      const focused = this.investigations.entityFocus();
      if (
        focused?.kind === 'technique' &&
        list.some((e) => e.technique.technique_id === focused.id)
      ) {
        this.selectedId.set(focused.id);
        return;
      }
      const id = this.selectedId();
      const stillThere =
        id !== null && list.some((e) => e.technique.technique_id === id);
      if (!stillThere) {
        this.selectedId.set(list[0]?.technique.technique_id ?? null);
      }
    });

    effect(() => {
      const target = this.investigations.entityFocus();
      if (!target || target.kind !== 'technique') {
        return;
      }
      if (target.epoch === this.lastEntityEpoch()) {
        return;
      }
      this.lastEntityEpoch.set(target.epoch);
      this.selectedId.set(target.id);
    });

    effect(() => {
      const entry = this.selectedEntry();
      if (!entry) {
        this.events.set([]);
        this.error.set(null);
        this.loading.set(false);
        return;
      }
      this.loadEvents(entry);
    });
  }

  isSelected(entry: TechniqueEntry): boolean {
    const selected = this.selectedEntry();
    return (
      !!selected &&
      selected.technique.technique_id === entry.technique.technique_id
    );
  }

  selectTechnique(entry: TechniqueEntry): void {
    this.selectedId.set(entry.technique.technique_id);
  }

  openCite(cite: Citation): void {
    this.drawer.show(cite, 'ATT&CK evidence citation');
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

  private loadEvents(entry: TechniqueEntry): void {
    const key = entry.technique.technique_id;
    const cached = this.cache.get(key);
    if (cached?.every((row) => Array.isArray(row.fields))) {
      this.events.set(cached);
      this.error.set(null);
      this.loading.set(false);
      return;
    }

    const citations = entry.citations;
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
          if (this.selectedEntry()?.technique.technique_id === key) {
            this.events.set(ordered);
          }
        },
        error: () => {
          if (this.selectedEntry()?.technique.technique_id === key) {
            this.error.set('Could not load event timeline.');
          }
        },
      });
  }

  private toRow(
    citation: Citation,
    event: EvidenceEventDto | null,
  ): TechniqueTimelineEvent {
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
