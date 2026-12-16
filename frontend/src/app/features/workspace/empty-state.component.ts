import { Component, input } from '@angular/core';

/** Calm empty / not-ready placeholder for panels and chat (spec edge: empty investigation). */
@Component({
  selector: 'app-empty-state',
  template: `
    <div class="empty" role="status">
      <p class="empty__title">{{ title() }}</p>
      @if (detail()) {
        <p class="empty__detail">{{ detail() }}</p>
      }
    </div>
  `,
  styles: `
    .empty {
      display: grid;
      gap: var(--sb-space-1);
      padding: var(--sb-space-3);
      min-height: 6rem;
      align-content: center;
      color: color-mix(in srgb, var(--sb-color-text) 68%, transparent);
      background:
        linear-gradient(
          135deg,
          color-mix(in srgb, var(--sb-color-accent) 6%, transparent),
          transparent 55%
        );
    }
    .empty__title {
      margin: 0;
      font-size: 0.95rem;
      font-weight: 600;
      color: color-mix(in srgb, var(--sb-color-text) 88%, transparent);
    }
    .empty__detail {
      margin: 0;
      font-size: 0.85rem;
      line-height: 1.4;
      max-width: 28rem;
    }
  `,
})
export class EmptyStateComponent {
  readonly title = input.required<string>();
  readonly detail = input<string>('');
}
