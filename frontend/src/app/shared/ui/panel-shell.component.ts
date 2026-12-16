import { Component, input, output } from '@angular/core';

import type { PanelFocus } from '../api';

/** Shared dashboard panel chrome with maximize/restore (FR-022 / T048). */
@Component({
  selector: 'app-panel-shell',
  template: `
    <section
      class="panel"
      [class.panel--maximized]="maximized()"
      [class.panel--compact]="compact()"
      [class.panel--lock-body]="!scrollBody()"
      [attr.aria-labelledby]="headingId"
    >
      <header class="panel__header">
        <h2 class="panel__title" [id]="headingId">{{ title() }}</h2>
        <button
          type="button"
          class="panel__max"
          (click)="maximizeToggle.emit()"
          [attr.aria-pressed]="maximized()"
          [attr.aria-label]="maximized() ? 'Restore panel' : 'Maximize panel'"
        >
          {{ maximized() ? 'Restore' : 'Maximize' }}
        </button>
      </header>
      <div class="panel__body">
        <ng-content />
      </div>
    </section>
  `,
  styles: `
    :host {
      display: block;
      min-height: 0;
      height: 100%;
    }
    .panel {
      display: flex;
      flex-direction: column;
      height: 100%;
      min-height: 10rem;
      background: color-mix(in srgb, var(--sb-color-surface) 92%, black);
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 12%, transparent);
      border-radius: var(--sb-radius);
      overflow: hidden;
    }
    .panel--maximized {
      min-height: 100%;
    }
    .panel--compact .panel__body {
      font-size: 0.86rem;
    }
    .panel__header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--sb-space-2);
      padding: var(--sb-space-2) var(--sb-space-3);
      border-bottom: 1px solid color-mix(in srgb, var(--sb-color-text) 10%, transparent);
    }
    .panel__title {
      margin: 0;
      font-family: var(--sb-font-display);
      font-size: 0.8rem;
      font-weight: 600;
      letter-spacing: 0.04em;
      text-transform: uppercase;
    }
    .panel__max {
      padding: 0.25rem 0.55rem;
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 22%, transparent);
      background: transparent;
      color: inherit;
      font: inherit;
      font-size: 0.72rem;
      letter-spacing: 0.03em;
      text-transform: uppercase;
      cursor: pointer;
    }
    .panel__max:hover {
      border-color: var(--sb-color-accent);
      color: var(--sb-color-accent);
    }
    .panel__body {
      flex: 1;
      min-height: 0;
      overflow: auto;
    }
    .panel--lock-body .panel__body {
      overflow: hidden;
      display: flex;
      flex-direction: column;
    }
  `,
})
export class PanelShellComponent {
  readonly title = input.required<string>();
  readonly panelId = input<Exclude<PanelFocus, null> | 'brief' | null>(null);
  readonly maximized = input(false);
  readonly compact = input(false);
  /** When false, panel body does not scroll; child manages scroll regions. */
  readonly scrollBody = input(true);
  readonly maximizeToggle = output<void>();

  get headingId(): string {
    const id = this.panelId() ?? this.title();
    return `panel-${String(id).toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
  }
}
