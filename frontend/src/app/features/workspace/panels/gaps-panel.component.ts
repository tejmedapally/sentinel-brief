import { Component, input, output } from '@angular/core';

import type { CoverageGapDto } from '../../../shared/api';
import { PanelShellComponent } from '../../../shared/ui';
import type { InvestigationStatus } from '../investigation.store';
import { EmptyStateComponent } from '../empty-state.component';

@Component({
  selector: 'app-gaps-panel',
  imports: [PanelShellComponent, EmptyStateComponent],
  template: `
    <app-panel-shell
      title="Coverage gaps"
      panelId="gaps"
      [maximized]="maximized()"
      [compact]="compact()"
      (maximizeToggle)="maximizeToggle.emit()"
    >
      @if (status() === 'building') {
        <app-empty-state
          title="Building investigation…"
          detail="Coverage gaps are evaluated during build."
        />
      } @else if (status() === 'empty') {
        <app-empty-state
          title="No gaps for this window"
          detail="Widen the focus window or Refresh after evidence is available."
        />
      } @else if (!gaps().length) {
        <app-empty-state
          title="No gaps recorded yet"
          detail="Coverage gaps and enrichment outcomes appear after build."
        />
      } @else {
        <ul class="gaps">
          @for (gap of gaps(); track gap.gap_id) {
            <li class="gaps__item">
              <div class="gaps__meta">
                <span class="gaps__id">{{ gap.gap_id }}</span>
                <span class="gaps__outcome">{{ gap.enrichment_outcome }}</span>
              </div>
              <p class="gaps__desc">{{ gap.description }}</p>
              @if (!compact() && gap.limits_confidence_for?.length) {
                <p class="gaps__limits">
                  Limits:
                  {{ gap.limits_confidence_for.join(', ') }}
                </p>
              }
            </li>
          }
        </ul>
      }
    </app-panel-shell>
  `,
  styles: `
    :host {
      display: block;
      height: 100%;
      min-height: 0;
    }
    .gaps {
      list-style: none;
      margin: 0;
      padding: var(--sb-space-2);
      display: grid;
      gap: var(--sb-space-2);
    }
    .gaps__item {
      padding: var(--sb-space-2);
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 12%, transparent);
    }
    .gaps__meta {
      display: flex;
      justify-content: space-between;
      gap: var(--sb-space-2);
      margin-bottom: 0.35rem;
      font-size: 0.72rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
    }
    .gaps__id {
      color: var(--sb-color-accent);
      font-weight: 650;
    }
    .gaps__outcome {
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }
    .gaps__desc {
      margin: 0 0 0.35rem;
      font-size: 0.9rem;
      line-height: 1.4;
    }
    .gaps__limits {
      margin: 0;
      font-size: 0.78rem;
      color: color-mix(in srgb, var(--sb-color-text) 60%, transparent);
    }
  `,
})
export class GapsPanelComponent {
  readonly status = input<InvestigationStatus>('idle');
  readonly gaps = input<CoverageGapDto[]>([]);
  readonly maximized = input(false);
  readonly compact = input(false);
  readonly maximizeToggle = output<void>();
}
