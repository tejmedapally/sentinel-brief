import { Component, computed, input, signal } from '@angular/core';

import type { AttackTechniqueRef } from '../api/models';
import {
  formatTactic,
  lookupAttackTechnique,
} from '../attack/catalogue';

@Component({
  selector: 'app-technique-chip',
  template: `
    <span
      class="wrap"
      (mouseenter)="onEnter()"
      (mouseleave)="onLeave()"
      (focusin)="onEnter()"
      (focusout)="onLeave()"
    >
      <button
        type="button"
        class="tech"
        [attr.aria-describedby]="open() ? tipId : null"
        [attr.aria-label]="ariaLabel()"
      >
        <span class="tech__id">{{ technique().technique_id }}</span>
        @if (showName()) {
          <span class="tech__name">{{ displayName() }}</span>
        }
      </button>

      @if (open()) {
        <div class="tip" role="tooltip" [id]="tipId">
          <p class="tip__eyebrow">MITRE ATT&amp;CK Enterprise</p>
          <p class="tip__id">{{ technique().technique_id }}</p>
          <p class="tip__title">{{ displayName() }}</p>
          <dl class="tip__dl">
            <div>
              <dt>Evidencing</dt>
              <dd>{{ technique().evidencing }}</dd>
            </div>
            @if (tacticsLabel(); as tactics) {
              <div>
                <dt>Tactic(s)</dt>
                <dd>{{ tactics }}</dd>
              </div>
            }
          </dl>
        </div>
      }
    </span>
  `,
  styles: `
    :host {
      display: inline-block;
      position: relative;
      max-width: 100%;
    }

    .wrap {
      display: inline-block;
      position: relative;
    }

    .tech {
      display: inline-flex;
      align-items: baseline;
      gap: 0.35rem;
      padding: 0.15rem 0.45rem;
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-accent) 45%, transparent);
      background: color-mix(in srgb, var(--sb-color-accent) 12%, transparent);
      color: inherit;
      font: inherit;
      font-size: 0.72rem;
      line-height: 1.3;
      cursor: help;
    }

    .tech:hover,
    .tech:focus-visible {
      border-color: var(--sb-color-accent);
      background: color-mix(in srgb, var(--sb-color-accent) 22%, transparent);
      outline: none;
    }

    .tech__id {
      font-weight: 700;
      letter-spacing: 0.04em;
      color: var(--sb-color-accent);
      font-variant-numeric: tabular-nums;
    }

    .tech__name {
      color: color-mix(in srgb, var(--sb-color-text) 82%, transparent);
    }

    .tip {
      position: absolute;
      left: 0;
      bottom: calc(100% + 0.4rem);
      z-index: 20;
      width: min(20rem, 70vw);
      padding: var(--sb-space-2) var(--sb-space-3);
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-accent) 40%, transparent);
      background: color-mix(in srgb, var(--sb-color-surface) 96%, black);
      box-shadow: 0 10px 28px color-mix(in srgb, black 40%, transparent);
      pointer-events: none;
    }

    .tip__eyebrow {
      margin: 0 0 0.2rem;
      font-size: 0.68rem;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: var(--sb-color-accent);
    }

    .tip__id {
      margin: 0;
      font-size: 0.85rem;
      font-weight: 700;
      letter-spacing: 0.04em;
      color: var(--sb-color-accent);
      font-variant-numeric: tabular-nums;
    }

    .tip__title {
      margin: 0.15rem 0 var(--sb-space-2);
      font-size: 0.92rem;
      font-weight: 650;
      line-height: 1.3;
    }

    .tip__dl {
      margin: 0;
      display: grid;
      gap: 0.25rem;
      font-size: 0.78rem;
    }

    .tip__dl > div {
      display: grid;
      grid-template-columns: 5.5rem minmax(0, 1fr);
      gap: var(--sb-space-2);
    }

    dt {
      color: color-mix(in srgb, var(--sb-color-text) 55%, transparent);
      text-transform: capitalize;
    }

    dd {
      margin: 0;
      text-transform: capitalize;
    }
  `,
})
export class TechniqueChipComponent {
  readonly technique = input.required<AttackTechniqueRef>();
  readonly showName = input(true);

  readonly open = signal(false);
  private leaveTimer: ReturnType<typeof setTimeout> | null = null;
  private static tipSeq = 0;
  readonly tipId = `tech-tip-${++TechniqueChipComponent.tipSeq}`;

  readonly meta = computed(() =>
    lookupAttackTechnique(this.technique().technique_id),
  );

  readonly displayName = computed(
    () => this.meta()?.name ?? this.technique().name,
  );

  readonly tacticsLabel = computed(() => {
    const tactics = this.meta()?.tactics ?? [];
    if (!tactics.length) {
      return null;
    }
    return tactics.map(formatTactic).join(', ');
  });

  readonly ariaLabel = computed(
    () =>
      `${this.technique().technique_id}: ${this.displayName()}, ${this.technique().evidencing}`,
  );

  onEnter(): void {
    if (this.leaveTimer) {
      clearTimeout(this.leaveTimer);
      this.leaveTimer = null;
    }
    this.open.set(true);
  }

  onLeave(): void {
    this.leaveTimer = setTimeout(() => this.open.set(false), 120);
  }
}
