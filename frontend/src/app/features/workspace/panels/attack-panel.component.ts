import {
  Component,
  computed,
  effect,
  inject,
  input,
  output,
  signal,
} from '@angular/core';

import type {
  AttackTechniqueRef,
  Citation,
  FindingDto,
} from '../../../shared/api';
import {
  CitationDrawerService,
  PanelShellComponent,
  ResolvedEventsListComponent,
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

@Component({
  selector: 'app-attack-panel',
  imports: [
    PanelShellComponent,
    EmptyStateComponent,
    TechniqueChipComponent,
    ResolvedEventsListComponent,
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

          <section class="atk__detail" aria-label="Technique evidence timeline">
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

              <app-resolved-events-list
                [citations]="entry.citations"
                [cacheKey]="entry.technique.technique_id"
                [compact]="compact()"
                emptyMessage="No events resolved for this technique."
                (citeActivated)="openCite($event)"
              />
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

    .atk__ev[data-ev='inferred'],
    .atk__n {
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }

    .atk__n {
      font-variant-numeric: tabular-nums;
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
    }
  `,
})
export class AttackPanelComponent {
  private readonly drawer = inject(CitationDrawerService);
  private readonly investigations = inject(InvestigationStore);

  readonly status = input<InvestigationStatus>('idle');
  readonly findings = input<FindingDto[]>([]);
  readonly maximized = input(false);
  readonly compact = input(false);
  readonly maximizeToggle = output<void>();

  readonly selectedId = signal<string | null>(null);
  private readonly lastEntityEpoch = signal(0);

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
          row = { technique: tech, cites: new Map(), titles: new Set() };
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
    return (
      (id ? list.find((e) => e.technique.technique_id === id) : null) ??
      list[0] ??
      null
    );
  });

  constructor() {
    effect(() => {
      const list = this.techniques();
      if (!list.length) {
        this.selectedId.set(null);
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
      if (id === null || !list.some((e) => e.technique.technique_id === id)) {
        this.selectedId.set(list[0]?.technique.technique_id ?? null);
      }
    });

    effect(() => {
      const target = this.investigations.entityFocus();
      if (
        !target ||
        target.kind !== 'technique' ||
        target.epoch === this.lastEntityEpoch()
      ) {
        return;
      }
      this.lastEntityEpoch.set(target.epoch);
      this.selectedId.set(target.id);
    });
  }

  isSelected(entry: TechniqueEntry): boolean {
    return (
      this.selectedEntry()?.technique.technique_id ===
      entry.technique.technique_id
    );
  }

  selectTechnique(entry: TechniqueEntry): void {
    this.selectedId.set(entry.technique.technique_id);
  }

  openCite(cite: Citation): void {
    this.drawer.show(cite, 'ATT&CK evidence citation');
  }
}
