import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';

import { AuthApi } from './auth.api';
import { ChatApi } from './chat.api';
import { InvestigationsApi } from './investigations.api';
import type {
  AuthSession,
  BuildInvestigationRequest,
  ChatRequest,
  ChatResponse,
  InvestigationState,
  LoginRequest,
  UserProfile,
} from './models';

/**
 * Facade over OpenAPI paths for feature modules.
 * Auth session side-effects stay in AuthService; this is transport only.
 */
@Injectable({ providedIn: 'root' })
export class SentinelBriefApi {
  private readonly authApi = inject(AuthApi);
  private readonly investigationsApi = inject(InvestigationsApi);
  private readonly chatApi = inject(ChatApi);

  login(body: LoginRequest): Observable<AuthSession> {
    return this.authApi.login(body);
  }

  logout(): Observable<void> {
    return this.authApi.logout();
  }

  me(): Observable<UserProfile> {
    return this.authApi.me();
  }

  buildInvestigation(
    body: BuildInvestigationRequest = {},
  ): Observable<InvestigationState> {
    return this.investigationsApi.build(body);
  }

  getInvestigationState(incidentId?: string): Observable<InvestigationState> {
    return this.investigationsApi.getState(incidentId);
  }

  chat(body: ChatRequest): Observable<ChatResponse> {
    return this.chatApi.ask(body);
  }
}
