"""Auth application service: login / logout / resolve current user."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sentinel_brief.auth.passwords import verify_password
from sentinel_brief.auth.seed import seed_users
from sentinel_brief.auth.tokens import TokenError, create_access_token, decode_access_token
from sentinel_brief.models import UserAccount, UserPublic, UserRole
from sentinel_brief.storage import get_session_repository, get_user_repository


class AuthError(Exception):
    """Invalid credentials or unauthorized."""


@dataclass(frozen=True)
class AuthSession:
    access_token: str
    token_type: str
    user: UserPublic
    jti: str
    expires_at: datetime


def ensure_seeded() -> None:
    seed_users()


def login(username: str, password: str) -> AuthSession:
    ensure_seeded()
    repo = get_user_repository()
    account = repo.get_by_username(username.strip())
    if account is None or not verify_password(password, account.password_hash):
        # Same message either way — avoid username enumeration
        raise AuthError("Invalid username or password")

    token, jti, expires_at = create_access_token(
        user_id=account.user_id,
        username=account.username,
        role=account.role,
    )
    return AuthSession(
        access_token=token,
        token_type="bearer",
        user=UserPublic.from_account(account),
        jti=jti,
        expires_at=expires_at,
    )


def logout(token: str) -> None:
    try:
        payload = decode_access_token(token)
    except TokenError:
        return
    jti = payload.get("jti")
    exp = payload.get("exp")
    if not jti or not exp:
        return
    get_session_repository().denylist(str(jti), int(exp))


def get_current_user(token: str) -> UserPublic:
    try:
        payload = decode_access_token(token)
    except TokenError as exc:
        raise AuthError("Invalid or expired token") from exc

    jti = payload.get("jti")
    if jti and get_session_repository().is_denylisted(str(jti)):
        raise AuthError("Token has been revoked")

    user_id = payload.get("sub")
    if not user_id:
        raise AuthError("Invalid token payload")

    account = get_user_repository().get_by_id(str(user_id))
    if account is None:
        # Fallback via username claim if id lookup fails
        username = payload.get("username")
        if username:
            account = get_user_repository().get_by_username(str(username))
    if account is None:
        raise AuthError("User not found")

    return UserPublic.from_account(account)


def get_account_for_token(token: str) -> UserAccount:
    public = get_current_user(token)
    account = get_user_repository().get_by_id(public.user_id)
    if account is None:
        account = get_user_repository().get_by_username(public.username)
    if account is None:
        raise AuthError("User not found")
    return account


def role_from_token(token: str) -> UserRole:
    return get_current_user(token).role
