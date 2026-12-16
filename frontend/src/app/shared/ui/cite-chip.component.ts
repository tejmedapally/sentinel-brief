import { DatePipe } from '@angular/common';
import {
  Component,
  DestroyRef,
  computed,
  inject,
  input,
  output,
  signal,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { of } from 'rxjs';
import { catchError, finalize } from 'rxjs/operators';

import { InvestigationsApi } from '../api/investigations.api';
import type { Citation, ResolvedCitationDto } from '../api/models';
import { SB_DATE_TIME } from '../datetime';
import { formatSourceLabel, normalizeSourceKey } from '../source';

@Component({
  selector: 'app-cite-chip',
  imports: [DatePipe],
  template: `
    <span
      class="wrap"
      (mouseenter)="onEnter()"
      (mouseleave)="onLeave()"
      (focusin)="onEnter()"
      (focusout)="onLeave()"
    >
      <button
        type="button"
        class="cite"
        [class.cite--pad]="citation().in_context_pad"
        [attr.data-source]="sourceKey()"
        [attr.aria-describedby]="open() ? tipId : null"
        (click)="activated.emit(citation())"
      >
        @if (sourceKey()) {
          <span class="cite__dot" aria-hidden="true"></span>
        }
        {{ citation().ref_type }}:{{ citation().ref_id }}
        @if (sourceLabel(); as src) {
          <span class="cite__src">{{ src }}</span>
        }
        @if (citation().in_context_pad) {
          <span class="cite__pad">pad</span>
        }
      </button>

      @if (open()) {
        <div class="tip" role="tooltip" [id]="tipId">
          @if (loading()) {
            <p class="tip__muted">Loading evidence…</p>
          } @else if (error(); as err) {
            <p class="tip__muted">{{ err }}</p>
          } @else if (resolved(); as res) {
            @if (res.event; as ev) {
              <p class="tip__eyebrow">Event</p>
              <p class="tip__title">{{ ev.event_name }}</p>
              <dl class="tip__dl">
                <div>
                  <dt>ID</dt>
                  <dd>{{ ev.event_id }}</dd>
                </div>
                <div>
                  <dt>Source</dt>
                  <dd [attr.data-source]="normalizeSourceKey(ev.source_type)">
                    <span class="tip__source">{{
                      formatSourceLabel(ev.source_type) || ev.source_type
                    }}</span>
                  </dd>
                </div>
                <div>
                  <dt>Time</dt>
                  <dd>{{ ev.timestamp | date: dateTimeFmt }}</dd>
                </div>
                @for (row of fieldRows(ev.raw_fields); track row.key) {
                  <div>
                    <dt>{{ row.key }}</dt>
                    <dd>{{ row.value }}</dd>
                  </div>
                }
              </dl>
            } @else if (res.alert; as alert) {
              <p class="tip__eyebrow">Alert</p>
              <p class="tip__title">{{ alert.name }}</p>
              <dl class="tip__dl">
                <div>
                  <dt>ID</dt>
                  <dd>{{ alert.alert_id }}</dd>
                </div>
                <div>
                  <dt>Severity</dt>
                  <dd>{{ alert.severity }}</dd>
                </div>
                @if (alert.timestamp) {
                  <div>
                    <dt>Time</dt>
                    <dd>{{ alert.timestamp | date: dateTimeFmt }}</dd>
                  </div>
                }
              </dl>
            } @else {
              <p class="tip__muted">Citation metadata only.</p>
              <dl class="tip__dl">
                <div>
                  <dt>ID</dt>
                  <dd>{{ citation().ref_id }}</dd>
                </div>
                <div>
                  <dt>Time</dt>
                  <dd>{{ citation().timestamp | date: dateTimeFmt }}</dd>
                </div>
              </dl>
            }
          }
        </div>
      }
    </span>
  `,
  styles: `
    :host {
      display: inline-block;
      position: relative;
      max-width: 100%;
    }

    .wrap {
      display: inline-block;
      position: relative;
    }

    .cite {
      display: inline-flex;
      align-items: center;
      gap: 0.28rem;
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 22%, transparent);
      border-radius: var(--sb-radius);
      background: transparent;
      color: inherit;
      font: inherit;
      font-size: 0.72rem;
      padding: 0.15rem 0.4rem;
      cursor: pointer;
    }

    .cite[data-source] {
      border-color: color-mix(in srgb, var(--sb-source) 55%, transparent);
      background: color-mix(in srgb, var(--sb-source) 10%, transparent);
    }

    .cite--pad {
      border-style: dashed;
    }

    .cite__dot {
      width: 0.45rem;
      height: 0.45rem;
      border-radius: 999px;
      background: var(--sb-source, var(--sb-color-accent));
      flex: 0 0 auto;
    }

    .cite__src {
      font-size: 0.62rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: var(--sb-source, color-mix(in srgb, var(--sb-color-text) 55%, transparent));
    }

    .cite__pad {
      font-size: 0.65rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: color-mix(in srgb, var(--sb-color-accent) 60%, #c9a227);
    }

    .cite:hover,
    .cite:focus-visible {
      border-color: var(--sb-source, var(--sb-color-accent));
      color: inherit;
      outline: none;
    }

    .tip__source {
      color: var(--sb-source, inherit);
      font-weight: 600;
    }

    .tip {
      position: absolute;
      left: 0;
      bottom: calc(100% + 0.4rem);
      z-index: 20;
      width: min(22rem, 70vw);
      padding: var(--sb-space-2) var(--sb-space-3);
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-accent) 40%, transparent);
      background: color-mix(in srgb, var(--sb-color-surface) 96%, black);
      box-shadow: 0 10px 28px color-mix(in srgb, black 40%, transparent);
      pointer-events: none;
    }

    .tip__eyebrow {
      margin: 0 0 0.2rem;
      font-size: 0.68rem;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: var(--sb-color-accent);
    }

    .tip__title {
      margin: 0 0 var(--sb-space-2);
      font-size: 0.9rem;
      font-weight: 650;
      line-height: 1.3;
    }

    .tip__muted {
      margin: 0;
      font-size: 0.8rem;
      color: color-mix(in srgb, var(--sb-color-text) 60%, transparent);
    }

    .tip__dl {
      margin: 0;
      display: grid;
      gap: 0.25rem;
      font-size: 0.78rem;
    }

    .tip__dl > div {
      display: grid;
      grid-template-columns: 5.5rem minmax(0, 1fr);
      gap: var(--sb-space-2);
    }

    dt {
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }

    dd {
      margin: 0;
      word-break: break-word;
    }
  `,
})
export class CiteChipComponent {
  private readonly api = inject(InvestigationsApi);
  private readonly destroyRef = inject(DestroyRef);

  readonly dateTimeFmt = SB_DATE_TIME;
  readonly citation = input.required<Citation>();
  readonly activated = output<Citation>();

  readonly open = signal(false);
  readonly loading = signal(false);
  readonly error = signal<string | null>(null);
  readonly resolved = signal<ResolvedCitationDto | null>(null);

  readonly sourceKey = computed(() => normalizeSourceKey(this.citation().source_type));
  readonly sourceLabel = computed(() => {
    const label = formatSourceLabel(this.citation().source_type);
    return label || null;
  });

  readonly normalizeSourceKey = normalizeSourceKey;
  readonly formatSourceLabel = formatSourceLabel;

  private leaveTimer: ReturnType<typeof setTimeout> | null = null;
  private static readonly cache = new Map<string, ResolvedCitationDto>();
  private static tipSeq = 0;
  readonly tipId = `cite-tip-${++CiteChipComponent.tipSeq}`;

  onEnter(): void {
    if (this.leaveTimer) {
      clearTimeout(this.leaveTimer);
      this.leaveTimer = null;
    }
    this.open.set(true);
    this.load();
  }

  onLeave(): void {
    this.leaveTimer = setTimeout(() => this.open.set(false), 120);
  }

  fieldRows(
    fields: Record<string, unknown> | undefined,
  ): { key: string; value: string }[] {
    if (!fields) {
      return [];
    }
    const prefer = [
      'host',
      'hostname',
      'user',
      'username',
      'account',
      'process_name',
      'command_line',
      'parent_process',
      'dst_ip',
      'dst_port',
      'file_name',
      'logon_type',
    ];
    const rows: { key: string; value: string }[] = [];
    for (const key of prefer) {
      const val = fields[key];
      if (val === undefined || val === null || val === '') {
        continue;
      }
      rows.push({ key, value: String(val) });
      if (rows.length >= 6) {
        break;
      }
    }
    return rows;
  }

  private load(): void {
    const cite = this.citation();
    const key = `${cite.ref_type}:${cite.ref_id}`;
    const cached = CiteChipComponent.cache.get(key);
    if (cached) {
      this.resolved.set(cached);
      this.error.set(null);
      this.loading.set(false);
      return;
    }
    if (this.resolved()) {
      return;
    }
    this.loading.set(true);
    this.error.set(null);
    this.api
      .resolveCitation(cite)
      .pipe(
        takeUntilDestroyed(this.destroyRef),
        catchError(() => {
          this.error.set('Could not load evidence detail.');
          return of(null);
        }),
        finalize(() => this.loading.set(false)),
      )
      .subscribe((res) => {
        if (!res) {
          return;
        }
        CiteChipComponent.cache.set(key, res);
        this.resolved.set(res);
      });
  }
}
