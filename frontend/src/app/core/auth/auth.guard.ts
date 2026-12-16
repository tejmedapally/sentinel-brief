import { inject } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';

import { TokenStore } from './token.store';

/** Require a stored JWT before entering workspace routes. */
export const authGuard: CanActivateFn = () => {
  const tokens = inject(TokenStore);
  const router = inject(Router);

  if (tokens.isAuthenticated()) {
    return true;
  }

  return router.createUrlTree(['/login']);
};

/** Send already-signed-in users away from the login page. */
export const guestGuard: CanActivateFn = () => {
  const tokens = inject(TokenStore);
  const router = inject(Router);

  if (!tokens.isAuthenticated()) {
    return true;
  }

  return router.createUrlTree(['/workspace']);
};
