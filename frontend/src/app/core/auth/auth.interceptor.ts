import { HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';

import { TokenStore } from './token.store';

/** Attach Bearer token to API calls when a session exists. */
export const authInterceptor: HttpInterceptorFn = (req, next) => {
  const token = inject(TokenStore).accessToken();
  if (!token || req.headers.has('Authorization')) {
    return next(req);
  }

  // Login has no session yet; avoid sending a stale token
  if (req.url.includes('/auth/login')) {
    return next(req);
  }

  return next(
    req.clone({
      setHeaders: { Authorization: `Bearer ${token}` },
    }),
  );
};
