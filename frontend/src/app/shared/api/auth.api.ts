import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';

import { API_BASE_URL } from '../../core/api.config';
import type { AuthSession, LoginRequest, UserProfile } from './models';

/** Thin HTTP client for /auth/* (contracts/api-openapi.yaml). */
@Injectable({ providedIn: 'root' })
export class AuthApi {
  private readonly http = inject(HttpClient);
  private readonly apiBase = inject(API_BASE_URL);

  login(body: LoginRequest): Observable<AuthSession> {
    return this.http.post<AuthSession>(`${this.apiBase}/auth/login`, body);
  }

  logout(): Observable<void> {
    return this.http.post<void>(`${this.apiBase}/auth/logout`, null);
  }

  me(): Observable<UserProfile> {
    return this.http.get<UserProfile>(`${this.apiBase}/auth/me`);
  }
}
