"""Build storage repositories from Settings.STORAGE_BACKEND."""

from __future__ import annotations

from functools import lru_cache

from sentinel_brief.config import get_settings
from sentinel_brief.storage.memory import (
    MemoryInvestigationRepository,
    MemorySessionRepository,
    MemoryUserRepository,
)
from sentinel_brief.storage.ports import (
    InvestigationRepository,
    SessionRepository,
    UserRepository,
)


@lru_cache
def get_user_repository() -> UserRepository:
    cfg = get_settings()
    if cfg.storage_backend.lower() == "dynamodb":
        from sentinel_brief.storage.dynamodb import DynamoUserRepository

        return DynamoUserRepository(cfg.ddb_table_app, region=cfg.aws_region)
    return MemoryUserRepository()


@lru_cache
def get_session_repository() -> SessionRepository:
    cfg = get_settings()
    if cfg.storage_backend.lower() == "dynamodb":
        from sentinel_brief.storage.dynamodb import DynamoSessionRepository

        return DynamoSessionRepository(cfg.ddb_table_app, region=cfg.aws_region)
    return MemorySessionRepository()


@lru_cache
def get_investigation_repository() -> InvestigationRepository:
    cfg = get_settings()
    if cfg.storage_backend.lower() == "dynamodb":
        from sentinel_brief.storage.dynamodb import DynamoInvestigationRepository

        return DynamoInvestigationRepository(
            cfg.ddb_table_investigations, region=cfg.aws_region
        )
    return MemoryInvestigationRepository()
