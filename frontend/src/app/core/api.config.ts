import { InjectionToken } from '@angular/core';

/** Backend origin for local FastAPI (`uvicorn --port 8000`). */
export const API_BASE_URL = new InjectionToken<string>('API_BASE_URL', {
  providedIn: 'root',
  factory: () => 'http://localhost:8000',
});
