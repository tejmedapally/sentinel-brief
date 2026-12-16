import { HttpErrorResponse } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Router } from '@angular/router';
import { Observable, catchError, map, of, tap, throwError } from 'rxjs';

import { AuthApi } from '../../shared/api';
import { InvestigationStore } from '../../features/workspace/investigation.store';
import type { LoginRequest, UserProfile } from './auth.models';
import { TokenStore } from './token.store';

@Injectable({ providedIn: 'root' })
export class AuthService {
  private readonly authApi = inject(AuthApi);
  private readonly router = inject(Router);
  private readonly tokens = inject(TokenStore);
  private readonly investigations = inject(InvestigationStore);

  readonly user = this.tokens.user;
  readonly isAuthenticated = this.tokens.isAuthenticated;
  readonly accessToken = this.tokens.accessToken;

  login(credentials: LoginRequest): Observable<UserProfile> {
    return this.authApi.login(credentials).pipe(
      tap((session) => this.tokens.setSession(session.access_token, session.user)),
      map((session) => session.user),
      catchError((err: unknown) => throwError(() => this.toAuthError(err))),
    );
  }

  logout(): Observable<void> {
    const finish = () => {
      this.tokens.clear();
      this.investigations.reset();
      void this.router.navigateByUrl('/login');
    };

    if (!this.tokens.accessToken()) {
      finish();
      return of(undefined);
    }

    return this.authApi.logout().pipe(
      tap(() => finish()),
      map(() => undefined),
      catchError(() => {
        // Always clear local session even if denylist call fails
        finish();
        return of(undefined);
      }),
    );
  }

  me(): Observable<UserProfile> {
    return this.authApi.me().pipe(
      tap((user) => {
        const token = this.tokens.accessToken();
        if (token) {
          this.tokens.setSession(token, user);
        }
      }),
      catchError((err: unknown) => {
        if (err instanceof HttpErrorResponse && err.status === 401) {
          this.tokens.clear();
        }
        return throwError(() => this.toAuthError(err));
      }),
    );
  }

  private toAuthError(err: unknown): Error {
    if (err instanceof HttpErrorResponse) {
      if (err.status === 401) {
        return new Error('Invalid username or password.');
      }
      const detail = typeof err.error?.detail === 'string' ? err.error.detail : null;
      return new Error(detail ?? `Request failed (${err.status}).`);
    }
    return err instanceof Error ? err : new Error('Unexpected auth error.');
  }
}
