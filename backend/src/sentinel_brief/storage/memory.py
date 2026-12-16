"""In-memory storage adapters (local/dev default)."""

from __future__ import annotations

import time
from typing import Any

from sentinel_brief.models import UserAccount


class MemoryUserRepository:
    def __init__(self) -> None:
        self._by_id: dict[str, UserAccount] = {}
        self._by_username: dict[str, str] = {}

    def get_by_username(self, username: str) -> UserAccount | None:
        user_id = self._by_username.get(username.lower())
        if user_id is None:
            return None
        return self._by_id.get(user_id)

    def get_by_id(self, user_id: str) -> UserAccount | None:
        return self._by_id.get(user_id)

    def upsert(self, user: UserAccount) -> None:
        self._by_id[user.user_id] = user
        self._by_username[user.username.lower()] = user.user_id

    def list_users(self) -> list[UserAccount]:
        return list(self._by_id.values())


class MemorySessionRepository:
    def __init__(self) -> None:
        self._denylist: dict[str, int] = {}

    def is_denylisted(self, jti: str) -> bool:
        exp = self._denylist.get(jti)
        if exp is None:
            return False
        if exp < int(time.time()):
            self._denylist.pop(jti, None)
            return False
        return True

    def denylist(self, jti: str, expires_at_epoch: int) -> None:
        self._denylist[jti] = expires_at_epoch


class MemoryInvestigationRepository:
    def __init__(self) -> None:
        # key -> (payload, expires_at_epoch | None)
        self._items: dict[str, tuple[dict[str, Any], int | None]] = {}

    def get(self, key: str) -> dict[str, Any] | None:
        item = self._items.get(key)
        if item is None:
            return None
        payload, expires_at = item
        if expires_at is not None and expires_at < int(time.time()):
            self._items.pop(key, None)
            return None
        return dict(payload)

    def put(
        self,
        key: str,
        state: dict[str, Any],
        *,
        ttl_seconds: int | None = None,
    ) -> None:
        expires_at = None
        if ttl_seconds is not None and ttl_seconds > 0:
            expires_at = int(time.time()) + ttl_seconds
        self._items[key] = (dict(state), expires_at)

    def delete(self, key: str) -> None:
        self._items.pop(key, None)
