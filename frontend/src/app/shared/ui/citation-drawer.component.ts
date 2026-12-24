import { DatePipe } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import { Component, effect, inject, signal } from '@angular/core';
import { finalize } from 'rxjs/operators';

import { InvestigationsApi } from '../api/investigations.api';
import type { EventLookupDto } from '../api/models';
import { SB_DATE_TIME } from '../datetime';
import { detectionDetail, detectorLabel, eventFieldRows } from '../event-detail';
import { formatSourceLabel, normalizeSourceKey } from '../source';
import { CitationDrawerService } from './citation-drawer.service';

/** Floating event detail — overlays without shifting page layout. */
@Component({
  selector: 'app-citation-drawer',
  imports: [DatePipe],
  template: `
    @if (drawer.target(); as target) {
      <div class="drawer-root" role="presentation">
        <button
          type="button"
          class="drawer-scrim"
          aria-label="Dismiss event detail"
          (click)="drawer.clear()"
        ></button>
        <aside class="drawer" aria-label="Event detail" role="dialog">
          <header class="drawer__header">
            <h3>{{ target.title }}</h3>
            <button type="button" class="drawer__close" (click)="drawer.clear()">
              Close
            </button>
          </header>

          @if (loading()) {
            <p class="drawer__muted">Loading event…</p>
          } @else if (error(); as err) {
            <p class="drawer__muted" role="alert">{{ err }}</p>
          } @else if (found(); as res) {
            <p class="drawer__title">{{ res.event.event_name }}</p>
            <p class="drawer__badge" [class.drawer__badge--in]="res.in_incident">
              {{
                res.in_incident
                  ? 'Part of this incident'
                  : 'Not linked to this incident'
              }}
            </p>
            <dl class="drawer__body">
              <div>
                <dt>ID</dt>
                <dd>{{ res.event.event_id }}</dd>
              </div>
              <div>
                <dt>source</dt>
                <dd [attr.data-source]="sourceKey(res.event.source_type)">
                  <span class="drawer__source">{{
                    sourceLabel(res.event.source_type)
                  }}</span>
                </dd>
              </div>
              <div>
                <dt>time</dt>
                <dd>{{ res.event.timestamp | date: dateTimeFmt }}</dd>
              </div>
              @if (res.phase && res.phase !== 'unmapped') {
                <div>
                  <dt>phase</dt>
                  <dd>{{ res.phase.replaceAll('_', ' ') }}</dd>
                </div>
              }
              @for (row of fieldRows(res.event.raw_fields); track row.label) {
                <div>
                  <dt>{{ row.label }}</dt>
                  <dd>{{ row.value }}</dd>
                </div>
              }
            </dl>
            <h4 class="drawer__subhead">What detected it</h4>
            @if (res.detections.length) {
              <ul class="drawer__detections">
                @for (row of res.detections; track $index) {
                  <li>
                    <span class="drawer__detector">{{
                      detectorLabel(row.detector)
                    }}</span>
                    {{ row.title }} ({{ detectionDetail(row) }})
                  </li>
                }
              </ul>
            } @else {
              <p class="drawer__muted">No rule or outlier model flagged it.</p>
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
      width: min(24rem, calc(100vw - 1.5rem));
      max-height: min(30rem, 70vh);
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
      grid-template-columns: 6.5rem minmax(0, 1fr);
      gap: 0.4rem;
    }
    dt {
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }
    dd {
      margin: 0;
      word-break: break-word;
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
    .drawer__badge {
      display: inline-block;
      margin: 0 0 0.45rem;
      padding: 0.12rem 0.45rem;
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 30%, transparent);
      border-radius: 999px;
      font-size: 0.7rem;
      font-weight: 650;
    }
    .drawer__badge--in {
      border-color: var(--sb-color-accent);
      color: var(--sb-color-accent);
    }
    .drawer__subhead {
      margin: 0.6rem 0 0.25rem;
      font-size: 0.68rem;
      font-weight: 650;
      color: color-mix(in srgb, var(--sb-color-text) 65%, transparent);
    }
    .drawer__detections {
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      gap: 0.35rem;
      font-size: 0.75rem;
      line-height: 1.35;
    }
    .drawer__detector {
      color: var(--sb-color-accent);
      font-weight: 650;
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
  readonly fieldRows = eventFieldRows;
  readonly detectorLabel = detectorLabel;
  readonly detectionDetail = detectionDetail;
  readonly sourceKey = normalizeSourceKey;

  readonly loading = signal(false);
  readonly error = signal<string | null>(null);
  readonly found = signal<EventLookupDto | null>(null);

  constructor() {
    effect((onCleanup) => {
      const target = this.drawer.target();
      this.found.set(null);
      this.error.set(null);
      this.loading.set(target !== null);
      if (!target) {
        return;
      }
      const request = this.api
        .lookUpEvent(target.eventId)
        .pipe(finalize(() => this.loading.set(false)))
        .subscribe({
          next: (res) => this.found.set(res),
          error: (err: unknown) =>
            this.error.set(
              err instanceof HttpErrorResponse && err.status === 404
                ? `${target.eventId} is not in this evidence pack.`
                : 'Could not load the event.',
            ),
        });
      onCleanup(() => request.unsubscribe());
    });
  }

  sourceLabel(raw: string): string {
    return formatSourceLabel(raw) || raw;
  }
}
