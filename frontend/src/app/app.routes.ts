import { Routes } from '@angular/router';

import { authGuard, guestGuard, LoginPage } from './core/auth';
import { WorkspacePage } from './features/workspace/workspace.page';

export const routes: Routes = [
  { path: 'login', component: LoginPage, canActivate: [guestGuard] },
  { path: 'workspace', component: WorkspacePage, canActivate: [authGuard] },
  { path: '', pathMatch: 'full', redirectTo: 'workspace' },
  { path: '**', redirectTo: 'workspace' },
];
