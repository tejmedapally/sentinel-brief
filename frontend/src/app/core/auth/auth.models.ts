/** Mirrors contracts/api-openapi.yaml UserProfile + AuthSession. */

export type UserRole = 'soc_analyst' | 'ciso';

export interface UserProfile {
  user_id: string;
  username: string;
  display_name: string;
  role: UserRole;
}

export interface AuthSession {
  access_token: string;
  token_type: 'bearer';
  user: UserProfile;
}

export interface LoginRequest {
  username: string;
  password: string;
}
