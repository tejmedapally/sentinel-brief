import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';

import { API_BASE_URL } from '../../core/api.config';
import type {
  BuildInvestigationRequest,
  Citation,
  InvestigationState,
  InvestigationSummary,
  ResolvedCitationDto,
} from './models';

/** Thin HTTP client for /investigations/* (contracts/api-openapi.yaml). */
@Injectable({ providedIn: 'root' })
export class InvestigationsApi {
  private readonly http = inject(HttpClient);
  private readonly apiBase = inject(API_BASE_URL);
  private activePackName: string | null = null;

  usePack(packName: string | null): void {
    this.activePackName = packName;
  }

  currentPackName(): string | null {
    return this.activePackName;
  }

  list(): Observable<{ investigations: InvestigationSummary[] }> {
    return this.http.get<{ investigations: InvestigationSummary[] }>(
      `${this.apiBase}/investigations`,
    );
  }

  build(body: BuildInvestigationRequest = {}): Observable<InvestigationState> {
    return this.http.post<InvestigationState>(
      `${this.apiBase}/investigations/build`,
      body,
    );
  }

  getState(packName?: string | null): Observable<InvestigationState> {
    return this.http.get<InvestigationState>(
      `${this.apiBase}/investigations/state`,
      packName ? { params: { pack_name: packName } } : {},
    );
  }

  resolveCitation(citation: Citation): Observable<ResolvedCitationDto> {
    return this.http.post<ResolvedCitationDto>(
      `${this.apiBase}/investigations/citations/resolve`,
      {
        ref_type: citation.ref_type,
        ref_id: citation.ref_id,
        source_type: citation.source_type ?? null,
        timestamp: citation.timestamp,
        pack_name: this.activePackName,
      },
    );
  }
}
