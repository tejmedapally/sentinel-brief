"""Storage ports (interfaces) for users/sessions and InvestigationState cache."""

from __future__ import annotations

from typing import Any, Protocol

from sentinel_brief.models import UserAccount


class UserRepository(Protocol):
    """Persist seeded users / app identity records."""

    def get_by_username(self, username: str) -> UserAccount | None: ...

    def get_by_id(self, user_id: str) -> UserAccount | None: ...

    def upsert(self, user: UserAccount) -> None: ...

    def list_users(self) -> list[UserAccount]: ...


class SessionRepository(Protocol):
    """Optional session / JWT denylist metadata."""

    def is_denylisted(self, jti: str) -> bool: ...

    def denylist(self, jti: str, expires_at_epoch: int) -> None: ...


class InvestigationRepository(Protocol):
    """
    Cache InvestigationState documents (store as JSON-serializable dict;
    validate with InvestigationState when reading/writing in build path).

    Key is typically investigation_id or f\"{user_id}:{evidence_hash}:{window}\".
    """

    def get(self, key: str) -> dict[str, Any] | None: ...

    def put(
        self,
        key: str,
        state: dict[str, Any],
        *,
        ttl_seconds: int | None = None,
    ) -> None: ...

    def delete(self, key: str) -> None: ...
