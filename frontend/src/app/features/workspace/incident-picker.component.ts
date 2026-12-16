import { Component, input, output } from '@angular/core';

import type { IncidentDto } from '../../shared/api';

@Component({
  selector: 'app-incident-picker',
  template: `
    <label class="picker">
      <span class="picker__label">Active incident</span>
      <select
        class="picker__select"
        [value]="activeId() ?? ''"
        (change)="onChange($event)"
        [disabled]="!incidents().length || disabled()"
        [attr.aria-label]="'Active incident'"
      >
        @if (!incidents().length) {
          <option value="">No incidents</option>
        }
        @for (inc of incidents(); track inc.incident_id) {
          <option [value]="inc.incident_id">
            {{ inc.title }} (rank {{ inc.severity_rank }})
          </option>
        }
      </select>
    </label>
  `,
  styles: `
    .picker {
      display: flex;
      align-items: center;
      gap: 0.4rem;
      min-width: min(100%, 16rem);
      max-width: 22rem;
    }
    .picker__label {
      font-size: 0.65rem;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      color: color-mix(in srgb, var(--sb-color-text) 60%, transparent);
      white-space: nowrap;
    }
    .picker__select {
      flex: 1 1 auto;
      min-width: 0;
      padding: 0.28rem 0.45rem;
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 25%, transparent);
      background: color-mix(in srgb, var(--sb-color-surface) 90%, black);
      color: inherit;
      font: inherit;
      font-size: 0.78rem;
    }
    .picker__select:disabled {
      opacity: 0.55;
    }
  `,
})
export class IncidentPickerComponent {
  readonly incidents = input<IncidentDto[]>([]);
  readonly activeId = input<string | null | undefined>(null);
  readonly disabled = input(false);
  readonly incidentChange = output<string>();

  onChange(event: Event): void {
    const value = (event.target as HTMLSelectElement).value;
    if (value) {
      this.incidentChange.emit(value);
    }
  }
}
