"""Authentication: seeded users, JWT, login/logout."""

from sentinel_brief.auth.seed import (
    SEED_PASSWORD_ANALYST,
    SEED_PASSWORD_CISO,
    seed_users,
)
from sentinel_brief.auth.service import (
    AuthError,
    AuthSession,
    ensure_seeded,
    get_current_user,
    login,
    logout,
)
from sentinel_brief.auth.tokens import TokenError

__all__ = [
    "AuthError",
    "AuthSession",
    "SEED_PASSWORD_ANALYST",
    "SEED_PASSWORD_CISO",
    "TokenError",
    "ensure_seeded",
    "get_current_user",
    "login",
    "logout",
    "seed_users",
]
