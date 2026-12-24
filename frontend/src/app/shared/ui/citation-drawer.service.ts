import { Injectable, signal } from '@angular/core';

import type { Citation } from '../api';

export interface DrawerTarget {
  eventId: string;
  title: string;
}

/** Shared event detail popup for citations and event lookup (FR-024 / T048). */
@Injectable({ providedIn: 'root' })
export class CitationDrawerService {
  private readonly targetSignal = signal<DrawerTarget | null>(null);

  readonly target = this.targetSignal.asReadonly();

  show(citation: Citation, title = 'Citation'): void {
    this.targetSignal.set({ eventId: citation.ref_id, title });
  }

  /** Open any event in the pack, whether or not the investigation cites it. */
  lookUp(eventId: string): void {
    this.targetSignal.set({ eventId, title: 'Event lookup' });
  }

  clear(): void {
    this.targetSignal.set(null);
  }
}
