import { Component, inject, input, output } from '@angular/core';

import type { Citation, FindingDto, SourceAlertDto } from '../../../shared/api';
import {
  CitationDrawerService,
  PanelShellComponent,
} from '../../../shared/ui';
import type { InvestigationStatus } from '../investigation.store';
import { EmptyStateComponent } from '../empty-state.component';

@Component({
  selector: 'app-provenance-panel',
  imports: [PanelShellComponent, EmptyStateComponent],
  template: `
    <app-panel-shell
      title="Provenance"
      panelId="provenance"
      [maximized]="maximized()"
      [compact]="compact()"
      (maximizeToggle)="maximizeToggle.emit()"
    >
      @if (status() === 'building') {
        <app-empty-state
          title="Building investigation…"
          detail="Alert preservation and finding origins will appear here."
        />
      } @else if (status() === 'empty') {
        <app-empty-state
          title="No provenance for this window"
          detail="Widen the focus window or Refresh after evidence is available."
        />
      } @else if (!alerts().length && !findings().length) {
        <app-empty-state
          title="No alerts or findings yet"
          detail="Source alerts and investigation origins will list here."
        />
      } @else {
        <div class="prov">
          <section class="prov__section" aria-label="Source alerts">
            <h3 class="prov__heading">Source alerts</h3>
            @if (!alerts().length) {
              <p class="prov__muted">No source alerts on this investigation.</p>
            } @else {
              <ul class="prov__list">
                @for (alert of alerts(); track alert.alert_id) {
                  <li
                    class="prov__item"
                    [class.prov__item--pad]="alert.in_context_pad"
                  >
                    <div class="prov__meta">
                      <span class="prov__id">{{ alert.alert_id }}</span>
                      <span class="prov__sev">{{ alert.severity }}</span>
                    </div>
                    <p class="prov__title">{{ alert.name }}</p>
                    @if (alert.in_context_pad) {
                      <p class="prov__pad">Outside selected focus (context pad)</p>
                    }
                    @if (!compact() && alert.scenario_id) {
                      <p class="prov__muted">Scenario {{ alert.scenario_id }}</p>
                    }
                    @if (!compact()) {
                      <p class="prov__muted">
                        Related:
                        {{ alert.related_event_ids.join(', ') || 'none' }}
                      </p>
                    }
                  </li>
                }
              </ul>
            }
          </section>

          <section class="prov__section" aria-label="Findings by origin">
            <h3 class="prov__heading">Findings (active incident)</h3>
            @if (!findings().length) {
              <p class="prov__muted">No findings for the active incident.</p>
            } @else {
              <ul class="prov__list">
                @for (finding of findings(); track finding.finding_id) {
                  <li
                    class="prov__item"
                    [class.prov__item--pad]="findingHasPad(finding)"
                  >
                    <div class="prov__meta">
                      <span class="prov__origin" [attr.data-origin]="finding.origin">
                        {{ finding.origin }}
                      </span>
                      <span class="prov__muted">{{ finding.confidence }}</span>
                    </div>
                    <p class="prov__title">{{ finding.title }}</p>
                    @if (findingHasPad(finding)) {
                      <p class="prov__pad">Includes context-pad evidence</p>
                    }
                    @if (!compact() && finding.summary) {
                      <p class="prov__muted">{{ finding.summary }}</p>
                    }
                    @if (!compact()) {
                      <p class="prov__muted">{{ finding.confidence_reason }}</p>
                      <div class="prov__cites">
                        @for (cite of finding.citations.slice(0, 4); track cite.ref_id) {
                          <button
                            type="button"
                            class="cite"
                            [class.cite--pad]="cite.in_context_pad"
                            (click)="openCite(cite)"
                          >
                            {{ cite.ref_type }}:{{ cite.ref_id }}
                            @if (cite.in_context_pad) {
                              <span class="cite__pad">pad</span>
                            }
                          </button>
                        }
                      </div>
                    }
                  </li>
                }
              </ul>
            }
          </section>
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
    .prov {
      display: grid;
      gap: var(--sb-space-3);
      padding: var(--sb-space-2);
    }
    .prov__heading {
      margin: 0 0 var(--sb-space-2);
      font-size: 0.75rem;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      color: var(--sb-color-accent);
    }
    .prov__list {
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      gap: var(--sb-space-2);
    }
    .prov__item {
      padding: var(--sb-space-2);
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 12%, transparent);
    }
    .prov__item--pad {
      border-style: dashed;
      border-color: color-mix(in srgb, var(--sb-color-accent) 40%, #c9a227);
    }
    .prov__meta {
      display: flex;
      justify-content: space-between;
      gap: var(--sb-space-2);
      margin-bottom: 0.35rem;
      font-size: 0.75rem;
    }
    .prov__id,
    .prov__sev {
      letter-spacing: 0.03em;
      text-transform: uppercase;
    }
    .prov__title {
      margin: 0 0 0.35rem;
      font-size: 0.9rem;
      line-height: 1.35;
    }
    .prov__muted {
      margin: 0;
      font-size: 0.8rem;
      color: color-mix(in srgb, var(--sb-color-text) 62%, transparent);
      line-height: 1.35;
    }
    .prov__pad {
      margin: 0 0 0.35rem;
      font-size: 0.7rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: color-mix(in srgb, var(--sb-color-accent) 60%, #c9a227);
    }
    .prov__origin {
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--sb-color-accent);
    }
    .prov__origin[data-origin='source_system'] {
      color: color-mix(in srgb, var(--sb-color-accent) 70%, white);
    }
    .prov__origin[data-origin='investigation'] {
      color: color-mix(in srgb, var(--sb-color-text) 80%, var(--sb-color-accent));
    }
    .prov__cites {
      display: flex;
      flex-wrap: wrap;
      gap: 0.35rem;
      margin-top: var(--sb-space-2);
    }
    .cite {
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 22%, transparent);
      border-radius: var(--sb-radius);
      background: transparent;
      color: inherit;
      font: inherit;
      font-size: 0.72rem;
      padding: 0.15rem 0.4rem;
      cursor: pointer;
    }
    .cite--pad {
      border-style: dashed;
      border-color: color-mix(in srgb, var(--sb-color-accent) 45%, #c9a227);
    }
    .cite__pad {
      margin-left: 0.25rem;
      font-size: 0.65rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: color-mix(in srgb, var(--sb-color-accent) 60%, #c9a227);
    }
  `,
})
export class ProvenancePanelComponent {
  private readonly drawer = inject(CitationDrawerService);

  readonly status = input<InvestigationStatus>('idle');
  readonly alerts = input<SourceAlertDto[]>([]);
  readonly findings = input<FindingDto[]>([]);
  readonly maximized = input(false);
  readonly compact = input(false);
  readonly maximizeToggle = output<void>();

  findingHasPad(finding: FindingDto): boolean {
    return finding.citations.some((c) => c.in_context_pad);
  }

  openCite(cite: Citation): void {
    this.drawer.show(cite, 'Finding citation');
  }
}
