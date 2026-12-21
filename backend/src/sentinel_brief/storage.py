"""DynamoDB storage repositories and factory functions (local Docker + AWS)."""

from __future__ import annotations

import json
import time
from functools import lru_cache
from typing import Any

import boto3
from botocore.exceptions import ClientError

from sentinel_brief.config import get_settings
from sentinel_brief.models import UserAccount, UserRole


# --- DynamoDB Client & Table Bootstrap ----------------------------------------


def _dynamodb_resource(*, region: str, endpoint_url: str) -> Any:
    kwargs: dict[str, Any] = {"region_name": region}
    if endpoint_url:
        # DynamoDB Local accepts any credential pair; using explicit local keys
        # keeps local dev working without requiring AWS IAM DynamoDB permissions.
        kwargs["endpoint_url"] = endpoint_url
        kwargs["aws_access_key_id"] = "local"
        kwargs["aws_secret_access_key"] = "local"
    return boto3.resource("dynamodb", **kwargs)


def _ensure_table(resource: Any, table_name: str, *, auto_create: bool) -> Any:
    if auto_create:
        client = resource.meta.client
        try:
            client.describe_table(TableName=table_name)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "ResourceNotFoundException":
                raise
            table = resource.create_table(
                TableName=table_name,
                KeySchema=[
                    {"AttributeName": "pk", "KeyType": "HASH"},
                    {"AttributeName": "sk", "KeyType": "RANGE"},
                ],
                AttributeDefinitions=[
                    {"AttributeName": "pk", "AttributeType": "S"},
                    {"AttributeName": "sk", "AttributeType": "S"},
                ],
                BillingMode="PAY_PER_REQUEST",
            )
            table.wait_until_exists()
            return table
    return resource.Table(table_name)


def ensure_tables() -> None:
    """Ensure DynamoDB tables exist when running against a local endpoint."""
    cfg = get_settings()
    endpoint = cfg.dynamodb_endpoint_url.strip()
    if not endpoint:
        return
    resource = _dynamodb_resource(region=cfg.aws_region, endpoint_url=endpoint)
    _ensure_table(resource, cfg.ddb_table_app, auto_create=True)
    _ensure_table(resource, cfg.ddb_table_investigations, auto_create=True)


# --- DynamoDB Repositories ----------------------------------------------------


class DynamoUserRepository:
    def __init__(self, table_name: str, *, region: str, endpoint_url: str = "") -> None:
        resource = _dynamodb_resource(region=region, endpoint_url=endpoint_url)
        self._table = _ensure_table(resource, table_name, auto_create=bool(endpoint_url))

    def get_by_username(self, username: str) -> UserAccount | None:
        item = self._table.get_item(Key={"pk": f"USER#{username.lower()}", "sk": "PROFILE"}).get("Item")
        return self._to_user(item) if item else None

    def get_by_id(self, user_id: str) -> UserAccount | None:
        kwargs: dict[str, Any] = {
            "FilterExpression": "user_id = :uid AND sk = :sk",
            "ExpressionAttributeValues": {":uid": user_id, ":sk": "PROFILE"},
        }
        while True:
            resp = self._table.scan(**kwargs)
            items = resp.get("Items") or []
            if items:
                return self._to_user(items[0])
            last_key = resp.get("LastEvaluatedKey")
            if not last_key:
                return None
            kwargs["ExclusiveStartKey"] = last_key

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
        items: list[dict[str, Any]] = []
        kwargs: dict[str, Any] = {
            "FilterExpression": "sk = :sk AND entity_type = :et",
            "ExpressionAttributeValues": {":sk": "PROFILE", ":et": "user"},
        }
        while True:
            resp = self._table.scan(**kwargs)
            items.extend(resp.get("Items") or [])
            last_key = resp.get("LastEvaluatedKey")
            if not last_key:
                break
            kwargs["ExclusiveStartKey"] = last_key
        return [self._to_user(i) for i in items]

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
    def __init__(self, table_name: str, *, region: str, endpoint_url: str = "") -> None:
        resource = _dynamodb_resource(region=region, endpoint_url=endpoint_url)
        self._table = _ensure_table(resource, table_name, auto_create=bool(endpoint_url))

    def is_denylisted(self, jti: str) -> bool:
        item = self._table.get_item(Key={"pk": f"DENY#{jti}", "sk": "JTI"}).get("Item")
        return bool(item) and int(item.get("expires_at", 0)) >= int(time.time())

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
    def __init__(self, table_name: str, *, region: str, endpoint_url: str = "") -> None:
        resource = _dynamodb_resource(region=region, endpoint_url=endpoint_url)
        self._table = _ensure_table(resource, table_name, auto_create=bool(endpoint_url))

    def get(self, key: str) -> dict[str, Any] | None:
        item = self._table.get_item(Key={"pk": f"INV#{key}", "sk": "STATE"}).get("Item")
        if not item:
            return None
        exp = item.get("expires_at")
        if exp is not None and int(exp) < int(time.time()):
            return None
        raw_json = item.get("payload_json")
        if isinstance(raw_json, str):
            loaded = json.loads(raw_json)
            return dict(loaded) if isinstance(loaded, dict) else None
        payload = item.get("payload")
        return dict(payload) if isinstance(payload, dict) else None

    def put(self, key: str, state: dict[str, Any], *, ttl_seconds: int | None = None) -> None:
        item: dict[str, Any] = {
            "pk": f"INV#{key}",
            "sk": "STATE",
            # JSON string avoids boto3 Decimal/float conversion issues on nested floats.
            "payload_json": json.dumps(state, default=str),
            "entity_type": "investigation",
        }
        if ttl_seconds and ttl_seconds > 0:
            expires_at = int(time.time()) + ttl_seconds
            item["expires_at"] = expires_at
            item["ttl"] = expires_at
        self._table.put_item(Item=item)

    def delete(self, key: str) -> None:
        self._table.delete_item(Key={"pk": f"INV#{key}", "sk": "STATE"})


# --- Factory ------------------------------------------------------------------


@lru_cache
def get_user_repository() -> DynamoUserRepository:
    cfg = get_settings()
    return DynamoUserRepository(
        cfg.ddb_table_app,
        region=cfg.aws_region,
        endpoint_url=cfg.dynamodb_endpoint_url.strip(),
    )


@lru_cache
def get_session_repository() -> DynamoSessionRepository:
    cfg = get_settings()
    return DynamoSessionRepository(
        cfg.ddb_table_app,
        region=cfg.aws_region,
        endpoint_url=cfg.dynamodb_endpoint_url.strip(),
    )


@lru_cache
def get_investigation_repository() -> DynamoInvestigationRepository:
    cfg = get_settings()
    return DynamoInvestigationRepository(
        cfg.ddb_table_investigations,
        region=cfg.aws_region,
        endpoint_url=cfg.dynamodb_endpoint_url.strip(),
    )
