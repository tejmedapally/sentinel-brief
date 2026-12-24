import { Component, input } from '@angular/core';

/** Shared panel frame. The selected tab names the panel, so there is no header. */
@Component({
  selector: 'app-panel-shell',
  template: `
    <section
      class="panel"
      [class.panel--compact]="compact()"
      [class.panel--lock-body]="!scrollBody()"
      [attr.aria-label]="title()"
    >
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
    .panel--compact .panel__body {
      font-size: 0.86rem;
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
  /** Read out by screen readers. */
  readonly title = input.required<string>();
  readonly compact = input(false);
  /** When false, panel body does not scroll; child manages scroll regions. */
  readonly scrollBody = input(true);
}
