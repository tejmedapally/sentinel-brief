import { Component, computed, input, output, signal } from '@angular/core';

import { formatSbDateShort } from '../../shared/datetime';

export interface TimeWindowChange {
  window_start: string;
  window_end: string;
  context_pad_minutes: number;
}

@Component({
  selector: 'app-time-window',
  template: `
    <fieldset class="tw" [disabled]="disabled()">
      <legend class="tw__legend">Focus window</legend>
      <p class="tw__range" aria-live="polite">
        {{ formatLabel(start()) }} → {{ formatLabel(end()) }}
      </p>
      <div class="tw__row">
        <label>
          <span>Start · {{ formatLabel(start()) }}</span>
          <input
            type="datetime-local"
            [value]="toLocalInput(start())"
            (change)="onStart($event)"
          />
        </label>
        <label>
          <span>End · {{ formatLabel(end()) }}</span>
          <input
            type="datetime-local"
            [value]="toLocalInput(end())"
            (change)="onEnd($event)"
          />
        </label>
        <label>
          <span>Pad (min)</span>
          <input
            type="number"
            min="0"
            step="15"
            [value]="pad()"
            (change)="onPad($event)"
          />
        </label>
        <button type="button" class="tw__apply" (click)="apply()">Apply</button>
        <button type="button" class="tw__reset" (click)="resetFull()">Full range</button>
      </div>
      @if (padActive()) {
        <p class="tw__pad-note" role="status">
          Context pad ±{{ pad() }}m is applied around the focus (clamped to collection
          bounds). Pad-only evidence is labeled outside focus.
        </p>
      } @else {
        <p class="tw__pad-note tw__pad-note--muted">
          Focus equals full collection range — context pad is a no-op.
        </p>
      }
    </fieldset>
  `,
  styles: `
    .tw {
      margin: 0;
      padding: var(--sb-space-2);
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 16%, transparent);
      border-radius: var(--sb-radius);
      min-width: min(100%, 40rem);
    }
    .tw__legend {
      padding: 0 0.35rem;
      font-size: 0.7rem;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      color: color-mix(in srgb, var(--sb-color-text) 60%, transparent);
    }
    .tw__range {
      margin: 0 0 var(--sb-space-2);
      font-size: 0.82rem;
      font-weight: 600;
      color: var(--sb-color-text);
    }
    .tw__row {
      display: flex;
      flex-wrap: wrap;
      gap: var(--sb-space-2);
      align-items: end;
    }
    label {
      display: grid;
      gap: 0.2rem;
      font-size: 0.72rem;
      color: color-mix(in srgb, var(--sb-color-text) 65%, transparent);
    }
    input {
      padding: 0.35rem 0.45rem;
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 22%, transparent);
      background: color-mix(in srgb, var(--sb-color-bg) 70%, black);
      color: inherit;
      font: inherit;
      font-size: 0.85rem;
    }
    input[type='number'] {
      width: 5rem;
    }
    .tw__apply,
    .tw__reset {
      padding: 0.4rem 0.7rem;
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 25%, transparent);
      background: transparent;
      color: inherit;
      font: inherit;
      font-size: 0.8rem;
      cursor: pointer;
    }
    .tw__apply {
      border-color: color-mix(in srgb, var(--sb-color-accent) 50%, transparent);
      color: var(--sb-color-accent);
    }
    .tw__pad-note {
      margin: var(--sb-space-2) 0 0;
      font-size: 0.78rem;
      color: var(--sb-color-accent);
    }
    .tw__pad-note--muted {
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
    }
  `,
})
export class TimeWindowComponent {
  readonly collectionStart = input.required<string>();
  readonly collectionEnd = input.required<string>();
  readonly windowStart = input.required<string>();
  readonly windowEnd = input.required<string>();
  readonly contextPadMinutes = input(60);
  readonly disabled = input(false);

  readonly windowChange = output<TimeWindowChange>();

  private readonly startEdit = signal<string | null>(null);
  private readonly endEdit = signal<string | null>(null);
  private readonly padEdit = signal<number | null>(null);

  readonly start = computed(() => this.startEdit() ?? this.windowStart());
  readonly end = computed(() => this.endEdit() ?? this.windowEnd());
  readonly pad = computed(() => this.padEdit() ?? this.contextPadMinutes());

  readonly padActive = computed(() => {
    const fullStart = Date.parse(this.collectionStart());
    const fullEnd = Date.parse(this.collectionEnd());
    const focusStart = Date.parse(this.start());
    const focusEnd = Date.parse(this.end());
    if ([fullStart, fullEnd, focusStart, focusEnd].some((n) => Number.isNaN(n))) {
      return this.pad() > 0;
    }
    return focusStart > fullStart || focusEnd < fullEnd;
  });

  formatLabel(iso: string): string {
    return formatSbDateShort(iso);
  }

  toLocalInput(iso: string): string {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) {
      return '';
    }
    const pad = (n: number) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  onStart(event: Event): void {
    const value = (event.target as HTMLInputElement).value;
    this.startEdit.set(new Date(value).toISOString());
  }

  onEnd(event: Event): void {
    const value = (event.target as HTMLInputElement).value;
    this.endEdit.set(new Date(value).toISOString());
  }

  onPad(event: Event): void {
    const value = Number((event.target as HTMLInputElement).value);
    this.padEdit.set(Number.isFinite(value) && value >= 0 ? value : 0);
  }

  apply(): void {
    this.windowChange.emit({
      window_start: this.start(),
      window_end: this.end(),
      context_pad_minutes: this.pad(),
    });
  }

  resetFull(): void {
    this.startEdit.set(this.collectionStart());
    this.endEdit.set(this.collectionEnd());
    this.padEdit.set(this.contextPadMinutes());
    this.windowChange.emit({
      window_start: this.collectionStart(),
      window_end: this.collectionEnd(),
      context_pad_minutes: this.contextPadMinutes(),
    });
  }
}
