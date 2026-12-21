"""Unit tests for DynamoDB repositories (JSON serialization, TTL, pagination)."""

from __future__ import annotations

import time
from typing import Any

from sentinel_brief.models import UserAccount, UserRole
from sentinel_brief.storage import (
    DynamoInvestigationRepository,
    DynamoSessionRepository,
    DynamoUserRepository,
)


class _FakeTable:
    """Minimal DynamoDB Table double supporting put_item, get_item, delete_item, scan."""

    def __init__(self) -> None:
        self.items: dict[tuple[str, str], dict[str, Any]] = {}

    def put_item(self, *, Item: dict[str, Any]) -> None:
        # Mirror boto3 DynamoDB's rejection of raw Python floats.
        def _reject_floats(v: Any) -> None:
            if isinstance(v, float):
                raise TypeError("Float types are not supported. Use Decimal types instead.")
            if isinstance(v, dict):
                for inner in v.values():
                    _reject_floats(inner)
            elif isinstance(v, list):
                for inner in v:
                    _reject_floats(inner)

        _reject_floats(Item)
        self.items[(Item["pk"], Item["sk"])] = dict(Item)

    def get_item(self, *, Key: dict[str, str]) -> dict[str, Any]:
        found = self.items.get((Key["pk"], Key["sk"]))
        return {"Item": dict(found)} if found is not None else {}

    def delete_item(self, *, Key: dict[str, str]) -> None:
        self.items.pop((Key["pk"], Key["sk"]), None)

    def scan(self, **kwargs: Any) -> dict[str, Any]:
        values = kwargs.get("ExpressionAttributeValues", {})
        uid = values.get(":uid")
        sk = values.get(":sk")
        et = values.get(":et")
        matched = []
        for item in self.items.values():
            if sk is not None and item.get("sk") != sk:
                continue
            if uid is not None and item.get("user_id") != uid:
                continue
            if et is not None and item.get("entity_type") != et:
                continue
            matched.append(dict(item))
        return {"Items": matched}


def _repo_with_fake_table(cls: type, table: _FakeTable) -> Any:
    inst = cls.__new__(cls)
    inst._table = table
    return inst


def test_investigation_repo_roundtrips_nested_floats_via_json() -> None:
    table = _FakeTable()
    repo: DynamoInvestigationRepository = _repo_with_fake_table(DynamoInvestigationRepository, table)

    payload = {"active_incident_id": "INC-1", "score": 0.95, "nested": [{"latency_ms": 12.5}]}
    repo.put("user:1:investigation", payload, ttl_seconds=3600)
    assert repo.get("user:1:investigation") == payload

    repo.delete("user:1:investigation")
    assert repo.get("user:1:investigation") is None


def test_user_and_session_repos_share_app_table_cleanly() -> None:
    table = _FakeTable()
    users: DynamoUserRepository = _repo_with_fake_table(DynamoUserRepository, table)
    sessions: DynamoSessionRepository = _repo_with_fake_table(DynamoSessionRepository, table)

    # Put a denylist entry first to ensure get_by_id scan skips non-user items.
    sessions.denylist("jti-123", int(time.time()) + 600)
    assert sessions.is_denylisted("jti-123") is True
    assert sessions.is_denylisted("jti-other") is False

    u = UserAccount(
        user_id="user-analyst",
        username="analyst",
        password_hash="hashed",
        display_name="SOC Analyst",
        role=UserRole.SOC_ANALYST,
    )
    users.upsert(u)
    assert users.get_by_username("ANALYST") == u
    assert users.get_by_id("user-analyst") == u
    assert users.list_users() == [u]
