"""Application settings loaded from environment / .env (T008)."""
from functools import lru_cache
from pathlib import Path
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict
_BACKEND_ROOT = Path(__file__).resolve().parents[2]
class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(_BACKEND_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )
    # Auth
    jwt_secret: str = Field(
        default="change-me-dev-only-use-32-chars!",
        alias="JWT_SECRET",
    )
    jwt_algorithm: str = Field(default="HS256", alias="JWT_ALGORITHM")
    jwt_expire_minutes: int = Field(default=480, alias="JWT_EXPIRE_MINUTES")
    # AWS / Bedrock — pin IDs; enable model access in the Bedrock console for BEDROCK_REGION
    aws_region: str = Field(default="us-east-1", alias="AWS_REGION")
    bedrock_region: str = Field(default="us-east-1", alias="BEDROCK_REGION")
    bedrock_model_id_narrate: str = Field(
        # Synthesis / Appendix A narrative (Sonnet family). Pin; do not float to latest.
        default="anthropic.claude-sonnet-4-20250514-v1:0",
        alias="BEDROCK_MODEL_ID_NARRATE",
    )
    bedrock_model_id_light: str = Field(
        # Routine / short answers (Haiku family). Pin; do not float to latest.
        default="anthropic.claude-haiku-4-20250514-v1:0",
        alias="BEDROCK_MODEL_ID_LIGHT",
    )
    # LangSmith
    langsmith_api_key: str = Field(default="", alias="LANGSMITH_API_KEY")
    langsmith_tracing: bool = Field(default=True, alias="LANGSMITH_TRACING")
    langsmith_project: str = Field(default="sentinel-brief", alias="LANGSMITH_PROJECT")
    # Storage
    storage_backend: str = Field(default="memory", alias="STORAGE_BACKEND")
    ddb_table_app: str = Field(default="sentinel-brief-app", alias="DDB_TABLE_APP")
    ddb_table_investigations: str = Field(
        default="sentinel-brief-investigations",
        alias="DDB_TABLE_INVESTIGATIONS",
    )
    # Evidence paths
    evidence_pack_path: str = Field(
        default="../data/siem_logs_with_scenarios.json",
        alias="EVIDENCE_PACK_PATH",
    )
    evidence_enrichment_path: str = Field(
        default="../data/siem_enrichment_mock.json",
        alias="EVIDENCE_ENRICHMENT_PATH",
    )
    attack_catalogue_path: str = Field(
        default="../data/attack",
        alias="ATTACK_CATALOGUE_PATH",
    )
    # Investigation defaults
    context_pad_minutes: int = Field(default=60, alias="CONTEXT_PAD_MINUTES")
    # Chat: auto (Bedrock with offline fallback), bedrock, offline
    chat_mode: str = Field(default="auto", alias="CHAT_MODE")

    def resolve_path(self, path_str: str) -> Path:
        path = Path(path_str)
        if path.is_absolute():
            return path
        return (_BACKEND_ROOT / path).resolve()
@lru_cache
def get_settings() -> Settings:
    return Settings()
