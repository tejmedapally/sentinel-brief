"""Seed v1 users: analyst (soc_analyst) and ciso."""

from __future__ import annotations

from sentinel_brief.auth.passwords import hash_password
from sentinel_brief.models import UserAccount, UserRole
from sentinel_brief.storage import get_user_repository

# Dev-only passwords — documented in backend/README.md
SEED_PASSWORD_ANALYST = "analyst123"
SEED_PASSWORD_CISO = "ciso123"

SEED_USERS: tuple[tuple[str, str, str, UserRole, str], ...] = (
    ("user-analyst", "analyst", "SOC Analyst", UserRole.SOC_ANALYST, SEED_PASSWORD_ANALYST),
    ("user-ciso", "ciso", "CISO", UserRole.CISO, SEED_PASSWORD_CISO),
)


def seed_users(*, force: bool = False) -> list[UserAccount]:
    """
    Upsert seeded accounts into the configured user repository.
    If force is False and both users already exist, still refreshes hashes only when missing.
    """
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
