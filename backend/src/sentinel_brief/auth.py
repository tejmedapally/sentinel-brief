"""Authentication: Argon2 passwords, HS256 JWT tokens, seeded v1 users, login/logout."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from passlib.context import CryptContext

from sentinel_brief.config import get_settings
from sentinel_brief.models import UserAccount, UserPublic, UserRole
from sentinel_brief.storage import get_session_repository, get_user_repository

# Dev-only passwords — documented in backend/README.md
SEED_PASSWORD_ANALYST = "analyst123"
SEED_PASSWORD_CISO = "ciso123"

SEED_USERS: tuple[tuple[str, str, str, UserRole, str], ...] = (
    ("user-analyst", "analyst", "SOC Analyst", UserRole.SOC_ANALYST, SEED_PASSWORD_ANALYST),
    ("user-ciso", "ciso", "CISO", UserRole.CISO, SEED_PASSWORD_CISO),
)

_pwd = CryptContext(schemes=["argon2"], deprecated="auto")


class AuthError(Exception):
    """Invalid credentials or unauthorized."""


class TokenError(Exception):
    """Invalid or expired token."""


@dataclass(frozen=True)
class AuthSession:
    access_token: str
    token_type: str
    user: UserPublic
    jti: str
    expires_at: datetime


def hash_password(plain: str) -> str:
    return _pwd.hash(plain)


def verify_password(plain: str, password_hash: str) -> bool:
    try:
        return _pwd.verify(plain, password_hash)
    except Exception:
        return False


def create_access_token(
    *,
    user_id: str,
    username: str,
    role: UserRole,
) -> tuple[str, str, datetime]:
    settings = get_settings()
    now = datetime.now(UTC)
    expires_at = now + timedelta(minutes=settings.jwt_expire_minutes)
    jti = str(uuid.uuid4())
    payload: dict[str, Any] = {
        "sub": user_id,
        "username": username,
        "role": str(role),
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return token, jti, expires_at


def decode_access_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    try:
        return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except jwt.PyJWTError as exc:
        raise TokenError(str(exc)) from exc


def seed_users(*, force: bool = False) -> list[UserAccount]:
    repo = get_user_repository()
    created: list[UserAccount] = []
    for user_id, username, display_name, role, plain in SEED_USERS:
        existing = repo.get_by_username(username)
        if existing is not None and not force:
            created.append(existing)
            continue
        account = UserAccount(
            user_id=user_id,
            username=username,
            password_hash=hash_password(plain),
            display_name=display_name,
            role=role,
        )
        repo.upsert(account)
        created.append(account)
    return created


def ensure_seeded() -> None:
    seed_users()


def login(username: str, password: str) -> AuthSession:
    ensure_seeded()
    account = get_user_repository().get_by_username(username.strip())
    if account is None or not verify_password(password, account.password_hash):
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
    if jti and exp:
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

    repo = get_user_repository()
    account = repo.get_by_id(str(user_id))
    if account is None and payload.get("username"):
        account = repo.get_by_username(str(payload["username"]))
    if account is None:
        raise AuthError("User not found")

    return UserPublic.from_account(account)
