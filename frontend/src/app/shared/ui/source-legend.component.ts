import { Component } from '@angular/core';

import { SOURCE_LEGEND } from '../source';

/** Compact color key for SIEM source_type (endpoint / auth / network / cloud). */
@Component({
  selector: 'app-source-legend',
  template: `
    <div class="legend" role="group" aria-label="SIEM source types">
      <span class="legend__title">Sources</span>
      <ul class="legend__list">
        @for (item of items; track item.key) {
          <li class="legend__item" [attr.data-source]="item.key">
            <span class="legend__swatch" aria-hidden="true"></span>
            <span class="legend__label">{{ item.label }}</span>
          </li>
        }
      </ul>
    </div>
  `,
  styles: `
    :host {
      display: block;
      min-width: 0;
    }

    .legend {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.35rem 0.65rem;
      font-size: 0.68rem;
      letter-spacing: 0.03em;
      color: color-mix(in srgb, var(--sb-color-text) 62%, transparent);
    }

    .legend__title {
      text-transform: uppercase;
      font-weight: 650;
      letter-spacing: 0.05em;
      color: color-mix(in srgb, var(--sb-color-text) 48%, transparent);
    }

    .legend__list {
      list-style: none;
      margin: 0;
      padding: 0;
      display: flex;
      flex-wrap: wrap;
      gap: 0.35rem 0.7rem;
    }

    .legend__item {
      display: inline-flex;
      align-items: center;
      gap: 0.3rem;
    }

    .legend__swatch {
      width: 0.55rem;
      height: 0.55rem;
      border-radius: 999px;
      background: var(--sb-source, color-mix(in srgb, var(--sb-color-text) 35%, transparent));
      box-shadow: 0 0 0 1px color-mix(in srgb, var(--sb-source, transparent) 40%, transparent);
    }

    .legend__label {
      text-transform: lowercase;
    }

    :host-context(.workspace__chrome) .legend,
    :host-context(.workspace__chrome) .legend__title {
      color: #d6e6ff;
    }
  `,
})
export class SourceLegendComponent {
  readonly items = SOURCE_LEGEND;
}
