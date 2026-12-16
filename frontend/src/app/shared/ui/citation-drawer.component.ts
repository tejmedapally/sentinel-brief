import { DatePipe } from '@angular/common';
import { Component, effect, inject, signal } from '@angular/core';
import { of, Subscription } from 'rxjs';
import { catchError, finalize } from 'rxjs/operators';

import { InvestigationsApi } from '../api/investigations.api';
import type { Citation, ResolvedCitationDto } from '../api/models';
import { SB_DATE_TIME } from '../datetime';
import {
  formatSourceLabel,
  normalizeSourceKey,
} from '../source';
import { CitationDrawerService } from './citation-drawer.service';

const PREFER_FIELDS = [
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
] as const;

/** Floating event/alert detail — overlays without shifting page layout. */
@Component({
  selector: 'app-citation-drawer',
  imports: [DatePipe],
  template: `
    @if (drawer.citation(); as cite) {
      <div class="drawer-root" role="presentation">
        <button
          type="button"
          class="drawer-scrim"
          aria-label="Dismiss citation detail"
          (click)="drawer.clear()"
        ></button>
        <aside class="drawer" aria-label="Citation detail" role="dialog">
          <header class="drawer__header">
            <h3>{{ drawer.title() }}</h3>
            <button type="button" class="drawer__close" (click)="drawer.clear()">
              Close
            </button>
          </header>

          @if (loading()) {
            <p class="drawer__muted">Loading evidence…</p>
          } @else if (error(); as err) {
            <p class="drawer__muted">{{ err }}</p>
          } @else if (resolved(); as res) {
            @if (res.event; as ev) {
              <p class="drawer__eyebrow">Event</p>
              <p class="drawer__title">{{ ev.event_name }}</p>
              <dl class="drawer__body">
                <div>
                  <dt>ID</dt>
                  <dd>{{ ev.event_id }}</dd>
                </div>
                <div>
                  <dt>Source</dt>
                  <dd [attr.data-source]="sourceKey(ev.source_type)">
                    <span class="drawer__source">{{
                      sourceLabel(ev.source_type) || ev.source_type
                    }}</span>
                  </dd>
                </div>
                <div>
                  <dt>Time</dt>
                  <dd>{{ ev.timestamp | date: dateTimeFmt }}</dd>
                </div>
                @if (ev.in_context_pad || cite.in_context_pad) {
                  <div class="drawer__pad">
                    <dt>Context</dt>
                    <dd>Outside selected focus (context pad)</dd>
                  </div>
                }
                @for (row of fieldRows(ev.raw_fields); track row.key) {
                  <div>
                    <dt>{{ row.key }}</dt>
                    <dd>{{ row.value }}</dd>
                  </div>
                }
              </dl>
            } @else if (res.alert; as alert) {
              <p class="drawer__eyebrow">Alert</p>
              <p class="drawer__title">{{ alert.name }}</p>
              <dl class="drawer__body">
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
                @if (alert.source_system) {
                  <div>
                    <dt>Source</dt>
                    <dd>{{ alert.source_system }}</dd>
                  </div>
                }
                @if (alert.related_event_ids?.length) {
                  <div>
                    <dt>Related</dt>
                    <dd>{{ alert.related_event_ids.join(', ') }}</dd>
                  </div>
                }
                @if (cite.in_context_pad) {
                  <div class="drawer__pad">
                    <dt>Context</dt>
                    <dd>Outside selected focus (context pad)</dd>
                  </div>
                }
              </dl>
            } @else {
              <p class="drawer__muted">Citation metadata only.</p>
              <dl class="drawer__body">
                <div>
                  <dt>Type</dt>
                  <dd>{{ cite.ref_type }}</dd>
                </div>
                <div>
                  <dt>ID</dt>
                  <dd>{{ cite.ref_id }}</dd>
                </div>
                <div>
                  <dt>Time</dt>
                  <dd>{{ cite.timestamp | date: dateTimeFmt }}</dd>
                </div>
                @if (cite.source_type) {
                  <div>
                    <dt>Source</dt>
                    <dd [attr.data-source]="sourceKey(cite.source_type)">
                      <span class="drawer__source">{{
                        sourceLabel(cite.source_type)
                      }}</span>
                    </dd>
                  </div>
                }
              </dl>
            }
          }
        </aside>
      </div>
    }
  `,
  styles: `
    :host {
      display: contents;
    }
    .drawer-root {
      position: fixed;
      inset: 0;
      z-index: 40;
      pointer-events: none;
    }
    .drawer-scrim {
      position: absolute;
      inset: 0;
      margin: 0;
      padding: 0;
      border: 0;
      background: color-mix(in srgb, black 28%, transparent);
      cursor: pointer;
      pointer-events: auto;
    }
    .drawer {
      position: absolute;
      left: max(0.75rem, env(safe-area-inset-left));
      bottom: max(0.75rem, env(safe-area-inset-bottom));
      width: min(17.5rem, calc(100vw - 1.5rem));
      max-height: min(14.5rem, 38vh);
      overflow: auto;
      padding: 0.55rem 0.7rem 0.65rem;
      border: 1px solid color-mix(in srgb, var(--sb-color-accent) 35%, transparent);
      border-radius: var(--sb-radius);
      background: color-mix(in srgb, var(--sb-color-surface) 96%, black);
      box-shadow: 0 10px 28px color-mix(in srgb, black 40%, transparent);
      pointer-events: auto;
    }
    .drawer__header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.5rem;
      margin-bottom: 0.4rem;
    }
    .drawer__header h3 {
      margin: 0;
      font-size: 0.68rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: var(--sb-color-accent);
    }
    .drawer__eyebrow {
      margin: 0;
      font-size: 0.6rem;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }
    .drawer__title {
      margin: 0.1rem 0 0.45rem;
      font-size: 0.82rem;
      font-weight: 650;
      line-height: 1.3;
    }
    .drawer__body {
      margin: 0;
      display: grid;
      gap: 0.25rem;
      font-size: 0.75rem;
    }
    .drawer__body > div {
      display: grid;
      grid-template-columns: 4.75rem 1fr;
      gap: 0.4rem;
    }
    dt {
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }
    dd {
      margin: 0;
      word-break: break-word;
    }
    .drawer__pad dd {
      color: var(--sb-color-accent);
    }
    .drawer__source {
      color: var(--sb-source, inherit);
      font-weight: 650;
      text-transform: lowercase;
    }
    .drawer__muted {
      margin: 0;
      font-size: 0.75rem;
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }
    .drawer__close {
      padding: 0.15rem 0.45rem;
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 25%, transparent);
      background: transparent;
      color: inherit;
      cursor: pointer;
      font: inherit;
      font-size: 0.7rem;
      flex: 0 0 auto;
    }
  `,
})
export class CitationDrawerComponent {
  readonly drawer = inject(CitationDrawerService);
  private readonly api = inject(InvestigationsApi);
  readonly dateTimeFmt = SB_DATE_TIME;

  readonly loading = signal(false);
  readonly error = signal<string | null>(null);
  readonly resolved = signal<ResolvedCitationDto | null>(null);

  private static readonly cache = new Map<string, ResolvedCitationDto>();

  constructor() {
    effect((onCleanup) => {
      const cite = this.drawer.citation();
      if (!cite) {
        this.resolved.set(null);
        this.error.set(null);
        this.loading.set(false);
        return;
      }
      const sub = this.load(cite);
      onCleanup(() => sub?.unsubscribe());
    });
  }

  sourceKey(raw: string | null | undefined): string | null {
    return normalizeSourceKey(raw);
  }

  sourceLabel(raw: string | null | undefined): string {
    return formatSourceLabel(raw) || raw || '';
  }

  fieldRows(
    fields: Record<string, unknown> | undefined,
  ): { key: string; value: string }[] {
    if (!fields) {
      return [];
    }
    const rows: { key: string; value: string }[] = [];
    for (const key of PREFER_FIELDS) {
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

  private load(cite: Citation): Subscription | null {
    const key = `${cite.ref_type}:${cite.ref_id}`;
    const cached = CitationDrawerComponent.cache.get(key);
    if (cached) {
      this.resolved.set(cached);
      this.error.set(null);
      this.loading.set(false);
      return null;
    }
    this.loading.set(true);
    this.error.set(null);
    this.resolved.set(null);
    return this.api
      .resolveCitation(cite)
      .pipe(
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
        CitationDrawerComponent.cache.set(key, res);
        this.resolved.set(res);
      });
  }
}
