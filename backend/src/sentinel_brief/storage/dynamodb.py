"""DynamoDB storage adapters (AWS MVP/prod)."""

from __future__ import annotations

import time
from typing import Any

import boto3

from sentinel_brief.models import UserAccount, UserRole


class DynamoUserRepository:
    """
    App table item shape:
      pk=USER#<user_id>, sk=PROFILE
      gsi1pk=USERNAME#<username> (optional — we also scan username attribute)
    Simplified: pk=USER#username for lookup by login; attributes hold profile.
    """

    def __init__(self, table_name: str, *, region: str) -> None:
        resource = boto3.resource("dynamodb", region_name=region)
        self._table = resource.Table(table_name)

    def get_by_username(self, username: str) -> UserAccount | None:
        resp = self._table.get_item(Key={"pk": f"USER#{username.lower()}", "sk": "PROFILE"})
        item = resp.get("Item")
        if not item:
            return None
        return self._to_user(item)

    def get_by_id(self, user_id: str) -> UserAccount | None:
        # Demo scale: scan is fine; add a GSI later if needed.
        resp = self._table.scan(
            FilterExpression="user_id = :uid AND sk = :sk",
            ExpressionAttributeValues={":uid": user_id, ":sk": "PROFILE"},
            Limit=1,
        )
        items = resp.get("Items") or []
        if not items:
            return None
        return self._to_user(items[0])

    def upsert(self, user: UserAccount) -> None:
        self._table.put_item(
            Item={
                "pk": f"USER#{user.username.lower()}",
                "sk": "PROFILE",
                "user_id": user.user_id,
                "username": user.username,
                "password_hash": user.password_hash,
                "display_name": user.display_name,
                "role": str(user.role),
                "entity_type": "user",
            }
        )

    def list_users(self) -> list[UserAccount]:
        resp = self._table.scan(
            FilterExpression="sk = :sk AND entity_type = :et",
            ExpressionAttributeValues={":sk": "PROFILE", ":et": "user"},
        )
        return [self._to_user(i) for i in resp.get("Items") or []]

    @staticmethod
    def _to_user(item: dict[str, Any]) -> UserAccount:
        return UserAccount(
            user_id=str(item["user_id"]),
            username=str(item["username"]),
            password_hash=str(item["password_hash"]),
            display_name=str(item["display_name"]),
            role=UserRole(str(item["role"])),
        )


class DynamoSessionRepository:
    def __init__(self, table_name: str, *, region: str) -> None:
        resource = boto3.resource("dynamodb", region_name=region)
        self._table = resource.Table(table_name)

    def is_denylisted(self, jti: str) -> bool:
        resp = self._table.get_item(Key={"pk": f"DENY#{jti}", "sk": "JTI"})
        item = resp.get("Item")
        if not item:
            return False
        exp = int(item.get("expires_at", 0))
        return exp >= int(time.time())

    def denylist(self, jti: str, expires_at_epoch: int) -> None:
        self._table.put_item(
            Item={
                "pk": f"DENY#{jti}",
                "sk": "JTI",
                "expires_at": expires_at_epoch,
                "ttl": expires_at_epoch,
                "entity_type": "denylist",
            }
        )


class DynamoInvestigationRepository:
    """Investigations table: pk=INV#<key>, sk=STATE, payload JSON map, optional ttl."""

    def __init__(self, table_name: str, *, region: str) -> None:
        resource = boto3.resource("dynamodb", region_name=region)
        self._table = resource.Table(table_name)

    def get(self, key: str) -> dict[str, Any] | None:
        resp = self._table.get_item(Key={"pk": f"INV#{key}", "sk": "STATE"})
        item = resp.get("Item")
        if not item:
            return None
        exp = item.get("expires_at")
        if exp is not None and int(exp) < int(time.time()):
            return None
        payload = item.get("payload")
        return dict(payload) if isinstance(payload, dict) else None

    def put(
        self,
        key: str,
        state: dict[str, Any],
        *,
        ttl_seconds: int | None = None,
    ) -> None:
        item: dict[str, Any] = {
            "pk": f"INV#{key}",
            "sk": "STATE",
            "payload": state,
            "entity_type": "investigation",
        }
        if ttl_seconds is not None and ttl_seconds > 0:
            expires_at = int(time.time()) + ttl_seconds
            item["expires_at"] = expires_at
            item["ttl"] = expires_at
        self._table.put_item(Item=item)

    def delete(self, key: str) -> None:
        self._table.delete_item(Key={"pk": f"INV#{key}", "sk": "STATE"})
