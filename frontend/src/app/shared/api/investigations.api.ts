import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';

import { API_BASE_URL } from '../../core/api.config';
import type {
  BuildInvestigationRequest,
  Citation,
  InvestigationState,
  ResolvedCitationDto,
} from './models';

/** Thin HTTP client for /investigations/* (contracts/api-openapi.yaml). */
@Injectable({ providedIn: 'root' })
export class InvestigationsApi {
  private readonly http = inject(HttpClient);
  private readonly apiBase = inject(API_BASE_URL);

  build(body: BuildInvestigationRequest = {}): Observable<InvestigationState> {
    return this.http.post<InvestigationState>(
      `${this.apiBase}/investigations/build`,
      body,
    );
  }

  getState(incidentId?: string): Observable<InvestigationState> {
    let params = new HttpParams();
    if (incidentId) {
      params = params.set('incident_id', incidentId);
    }
    return this.http.get<InvestigationState>(`${this.apiBase}/investigations/state`, {
      params,
    });
  }

  resolveCitation(citation: Citation): Observable<ResolvedCitationDto> {
    return this.http.post<ResolvedCitationDto>(
      `${this.apiBase}/investigations/citations/resolve`,
      {
        ref_type: citation.ref_type,
        ref_id: citation.ref_id,
        source_type: citation.source_type ?? null,
        timestamp: citation.timestamp,
        in_context_pad: citation.in_context_pad ?? false,
      },
    );
  }
}
