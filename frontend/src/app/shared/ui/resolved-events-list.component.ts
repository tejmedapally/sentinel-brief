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

import { InvestigationsApi } from '../api/investigations.api';
import type { Citation, EvidenceEventDto } from '../api';
import { SB_DATE_TIME } from '../datetime';
import { formatSourceLabel, normalizeSourceKey } from '../source';
import { CiteChipComponent } from './cite-chip.component';

interface ResolvedEventRow {
  citation: Citation;
  event: EvidenceEventDto | null;
  label: string;
  detail: string | null;
  source: string | null;
  fields: { key: string; value: string }[];
}

const PREFERRED_FIELDS = [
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

@Component({
  selector: 'app-resolved-events-list',
  imports: [CiteChipComponent, DatePipe],
  template: `
    @if (loading()) {
      <p class="rel__muted">Loading events…</p>
    } @else if (error()) {
      <p class="rel__muted">{{ error() }}</p>
    } @else if (!rows().length) {
      <p class="rel__muted">{{ emptyMessage() }}</p>
    } @else {
      <ol class="rel__track">
        @for (row of rows(); track row.citation.ref_id; let i = $index) {
          <li
            class="rel__step"
            [class.rel__step--flash]="isHighlighted(row.citation)"
            [attr.id]="domIdPrefix() ? domIdPrefix() + row.citation.ref_id : null"
            [style.--step-i]="i"
          >
            <div class="rel__step-main">
              <div class="rel__step-meta">
                <time [attr.datetime]="row.citation.timestamp">
                  {{ row.citation.timestamp | date: dateTimeFmt }}
                </time>
                <app-cite-chip
                  [citation]="row.citation"
                  (activated)="citeActivated.emit($event)"
                />
                @if (row.source) {
                  <span
                    class="rel__source"
                    [attr.data-source]="sourceKey(row.source)"
                    >{{ sourceLabel(row.source) }}</span
                  >
                }
              </div>
              <p class="rel__step-label">{{ row.label }}</p>
            </div>
            <div class="rel__step-side">
              @if (visibleFields(row.fields).length) {
                <dl class="rel__fields">
                  @for (field of visibleFields(row.fields); track field.key) {
                    <div class="rel__field">
                      <dt>{{ field.key }}</dt>
                      <dd>{{ field.value }}</dd>
                    </div>
                  }
                </dl>
              } @else {
                <p class="rel__step-detail">
                  {{ row.detail || 'No additional SIEM fields on this event.' }}
                </p>
              }
            </div>
          </li>
        }
      </ol>
    }
  `,
  styles: `
    .rel__muted {
      margin: 0;
      font-size: 0.82rem;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }

    .rel__track {
      list-style: none;
      margin: 0;
      padding: 0 0 0 0.7rem;
      display: grid;
      gap: 0.55rem;
      border-left: 2px solid
        color-mix(in srgb, var(--sb-color-accent) 40%, transparent);
    }

    .rel__step {
      display: grid;
      grid-template-columns: minmax(10.5rem, 0.42fr) minmax(0, 1fr);
      gap: 0.55rem 0.9rem;
      padding: 0.35rem 0.35rem 0.45rem 0.6rem;
      border-radius: var(--sb-radius);
      animation: rel-in 220ms ease both;
      animation-delay: calc(var(--step-i, 0) * 28ms);
    }

    .rel__step:hover {
      background: color-mix(in srgb, var(--sb-color-accent) 6%, transparent);
    }

    .rel__step--flash {
      border: 1px solid color-mix(in srgb, var(--sb-color-accent) 55%, transparent);
      background: color-mix(in srgb, var(--sb-color-accent) 16%, transparent);
      box-shadow: 0 0 0 1px color-mix(in srgb, var(--sb-color-accent) 25%, transparent);
      animation: rel-flash 1.2s ease;
    }

    .rel__step-main,
    .rel__step-side {
      min-width: 0;
    }

    .rel__step-meta {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.38rem;
      margin-bottom: 0.18rem;
      font-size: 0.7rem;
      font-variant-numeric: tabular-nums;
      color: color-mix(in srgb, var(--sb-color-text) 58%, transparent);
    }

    .rel__source {
      font-size: 0.64rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      font-weight: 650;
      color: var(--sb-source, color-mix(in srgb, var(--sb-color-accent) 75%, white));
    }

    .rel__step-label {
      margin: 0;
      font-size: 0.86rem;
      font-weight: 600;
      line-height: 1.3;
    }

    .rel__step-detail {
      margin: 0;
      font-size: 0.76rem;
      line-height: 1.35;
      color: color-mix(in srgb, var(--sb-color-text) 65%, transparent);
      word-break: break-word;
    }

    .rel__fields {
      margin: 0;
      display: grid;
      gap: 0.18rem;
    }

    .rel__field {
      display: grid;
      grid-template-columns: minmax(5.2rem, 0.35fr) minmax(0, 1fr);
      gap: 0.32rem 0.52rem;
      font-size: 0.73rem;
      line-height: 1.35;
    }

    .rel__field dt {
      margin: 0;
      color: color-mix(in srgb, var(--sb-color-text) 50%, transparent);
      font-weight: 500;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .rel__field dd {
      margin: 0;
      color: color-mix(in srgb, var(--sb-color-text) 90%, transparent);
      overflow-wrap: anywhere;
      word-break: break-word;
    }

    @keyframes rel-in {
      from {
        opacity: 0;
        transform: translateY(4px);
      }
      to {
        opacity: 1;
        transform: none;
      }
    }

    @keyframes rel-flash {
      0% {
        background: color-mix(in srgb, var(--sb-color-accent) 28%, transparent);
      }
      100% {
        background: color-mix(in srgb, var(--sb-color-accent) 16%, transparent);
      }
    }

    @media (max-width: 720px) {
      .rel__step {
        grid-template-columns: 1fr;
      }
    }

    @media (prefers-reduced-motion: reduce) {
      .rel__step {
        animation: none;
      }
    }
  `,
})
export class ResolvedEventsListComponent {
  private readonly api = inject(InvestigationsApi);
  private readonly destroyRef = inject(DestroyRef);

  readonly citations = input<Citation[]>([]);
  readonly cacheKey = input<string>('');
  readonly compact = input(false);
  readonly emptyMessage = input('No events resolved.');
  readonly highlightedRefId = input<string | null>(null);
  readonly domIdPrefix = input<string>('');
  readonly citeActivated = output<Citation>();
  readonly loaded = output<void>();

  readonly dateTimeFmt = SB_DATE_TIME;
  readonly loading = signal(false);
  readonly error = signal<string | null>(null);
  readonly rows = signal<ResolvedEventRow[]>([]);

  private readonly cache = new Map<string, ResolvedEventRow[]>();
  private readonly fieldLimit = computed(() => (this.compact() ? 6 : 12));

  constructor() {
    effect(() => {
      const cites = this.citations();
      const pack = this.api.currentPackName() ?? '';
      const suffix =
        this.cacheKey() ||
        cites.map((c) => `${c.ref_type}:${c.ref_id}`).join(',');
      this.load(`${pack}:${suffix}`, cites);
    });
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

  isHighlighted(cite: Citation): boolean {
    const hi = this.highlightedRefId();
    return !!hi && cite.ref_id === hi;
  }

  private load(key: string, citations: Citation[]): void {
    const cached = this.cache.get(key);
    if (cached) {
      this.rows.set(cached);
      this.error.set(null);
      this.loading.set(false);
      return;
    }

    if (!citations.length) {
      this.rows.set([]);
      this.error.set(null);
      this.loading.set(false);
      return;
    }

    this.loading.set(true);
    this.error.set(null);
    this.rows.set([]);

    const orderedCites = [...citations].sort((a, b) =>
      a.timestamp.localeCompare(b.timestamp),
    );
    forkJoin(
      orderedCites.map((cite) =>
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
        next: (resolved) => {
          const ordered = [...resolved].sort((a, b) =>
            a.citation.timestamp.localeCompare(b.citation.timestamp),
          );
          this.cache.set(key, ordered);
          const pack = this.api.currentPackName() ?? '';
          const suffix =
            this.cacheKey() ||
            this.citations()
              .map((c) => `${c.ref_type}:${c.ref_id}`)
              .join(',');
          const currentKey = `${pack}:${suffix}`;
          if (currentKey === key) {
            this.rows.set(ordered);
            queueMicrotask(() => this.loaded.emit());
          }
        },
        error: () => {
          this.error.set('Could not load event timeline.');
        },
      });
  }

  private toRow(
    citation: Citation,
    event: EvidenceEventDto | null,
  ): ResolvedEventRow {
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
    const fields: { key: string; value: string }[] = [];
    const seen = new Set<string>();
    const pushField = (k: string, val: unknown) => {
      if (val === undefined || val === null) {
        return;
      }
      const text = String(val).trim();
      if (!text || seen.has(k)) {
        return;
      }
      seen.add(k);
      fields.push({ key: k, value: text });
    };
    for (const k of PREFERRED_FIELDS) {
      pushField(k, raw[k]);
    }
    for (const [k, val] of Object.entries(raw)) {
      if (fields.length >= 12) {
        break;
      }
      pushField(k, val);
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
