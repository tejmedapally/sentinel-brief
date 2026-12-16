import { Injectable, signal } from '@angular/core';

import type { Citation } from '../api';

/** Shared citation inspect drawer for dashboard panels (FR-024 / T048). */
@Injectable({ providedIn: 'root' })
export class CitationDrawerService {
  private readonly citationSignal = signal<Citation | null>(null);
  private readonly titleSignal = signal<string>('Citation');

  readonly citation = this.citationSignal.asReadonly();
  readonly title = this.titleSignal.asReadonly();
  readonly open = () => this.citationSignal() !== null;

  show(citation: Citation, title = 'Citation'): void {
    this.titleSignal.set(title);
    this.citationSignal.set(citation);
  }

  clear(): void {
    this.citationSignal.set(null);
  }
}
