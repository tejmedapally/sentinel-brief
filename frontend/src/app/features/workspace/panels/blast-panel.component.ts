import {
  Component,
  computed,
  effect,
  inject,
  input,
  output,
  signal,
} from '@angular/core';

import type { BlastRadiusItemDto, Citation } from '../../../shared/api';
import {
  CitationDrawerService,
  PanelShellComponent,
  ResolvedEventsListComponent,
} from '../../../shared/ui';
import {
  InvestigationStore,
  type InvestigationStatus,
} from '../investigation.store';
import { EmptyStateComponent } from '../empty-state.component';

@Component({
  selector: 'app-blast-panel',
  imports: [
    PanelShellComponent,
    EmptyStateComponent,
    ResolvedEventsListComponent,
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

          <section class="blast__detail" aria-label="Entity activity timeline">
            @if (selectedItem(); as item) {
              <header class="blast__detail-head">
                <p class="blast__kind">{{ item.kind }}</p>
                <h4 class="blast__detail-title">{{ item.value }}</h4>
                <p class="blast__detail-sub">
                  {{ item.citations.length }} SIEM event(s) · chronological
                </p>
              </header>

              <app-resolved-events-list
                [citations]="item.citations"
                [cacheKey]="entityKey(item)"
                [compact]="compact()"
                emptyMessage="No events resolved for this entity."
                (citeActivated)="openCite($event)"
              />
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
      grid-template-columns: minmax(11rem, 32%) minmax(0, 1fr);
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
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      margin: 0;
      padding: 0 0.35rem;
      font-size: 0.68rem;
      font-weight: 600;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }

    .blast__n {
      font-variant-numeric: tabular-nums;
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
      gap: 0.5rem;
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
      font-size: 0.84rem;
      font-weight: 600;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      min-width: 0;
    }

    .blast__item-meta {
      flex: 0 0 auto;
      font-size: 0.68rem;
      font-variant-numeric: tabular-nums;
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
      line-height: 1.3;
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
  `,
})
export class BlastPanelComponent {
  private readonly drawer = inject(CitationDrawerService);
  private readonly investigations = inject(InvestigationStore);

  readonly status = input<InvestigationStatus>('idle');
  readonly items = input<BlastRadiusItemDto[]>([]);
  readonly maximized = input(false);
  readonly compact = input(false);
  readonly maximizeToggle = output<void>();

  readonly selectedKey = signal<string | null>(null);
  private readonly lastEntityEpoch = signal(0);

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
    return (
      (key ? all.find((i) => this.entityKey(i) === key) : null) ??
      this.hosts()[0] ??
      this.accounts()[0] ??
      null
    );
  });

  constructor() {
    effect(() => {
      const items = this.items();
      if (!items.length) {
        this.selectedKey.set(null);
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
      if (key === null || !items.some((i) => this.entityKey(i) === key)) {
        const first = this.hosts()[0] ?? this.accounts()[0] ?? null;
        this.selectedKey.set(first ? this.entityKey(first) : null);
      }
    });

    effect(() => {
      const target = this.investigations.entityFocus();
      if (
        !target ||
        (target.kind !== 'host' && target.kind !== 'account') ||
        target.epoch === this.lastEntityEpoch()
      ) {
        return;
      }
      this.lastEntityEpoch.set(target.epoch);
      this.selectedKey.set(`${target.kind}:${target.id}`);
    });
  }

  entityKey(item: BlastRadiusItemDto): string {
    return `${item.kind}:${item.value}`;
  }

  isSelected(item: BlastRadiusItemDto): boolean {
    const sel = this.selectedItem();
    return !!sel && this.entityKey(sel) === this.entityKey(item);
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
}
