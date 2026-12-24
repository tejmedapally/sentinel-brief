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
        # Synthesis / Appendix A narrative (Sonnet inference profile). Pin; do not float to latest.
        default="us.anthropic.claude-sonnet-4-6",
        alias="BEDROCK_MODEL_ID_NARRATE",
    )
    bedrock_model_id_light: str = Field(
        # Routine / short answers (Haiku inference profile). Pin; do not float to latest.
        default="us.anthropic.claude-haiku-4-5-20251001-v1:0",
        alias="BEDROCK_MODEL_ID_LIGHT",
    )
    # LangSmith
    langsmith_api_key: str = Field(default="", alias="LANGSMITH_API_KEY")
    langsmith_tracing: bool = Field(default=True, alias="LANGSMITH_TRACING")
    langsmith_project: str = Field(default="sentinel-brief", alias="LANGSMITH_PROJECT")
    langsmith_endpoint: str = Field(
        default="https://api.smith.langchain.com",
        alias="LANGSMITH_ENDPOINT",
    )
    # Storage (DynamoDB: set DYNAMODB_ENDPOINT_URL for local Docker, leave blank for AWS)
    dynamodb_endpoint_url: str = Field(default="", alias="DYNAMODB_ENDPOINT_URL")
    ddb_table_app: str = Field(default="sentinel-brief-app", alias="DDB_TABLE_APP")
    ddb_table_investigations: str = Field(
        default="sentinel-brief-investigations",
        alias="DDB_TABLE_INVESTIGATIONS",
    )
    # Evidence paths
    evidence_pack_path: str = Field(
        default="../data/siem_logs.json",
        alias="EVIDENCE_PACK_PATH",
    )
    attack_catalogue_path: str = Field(
        default="../data/attack",
        alias="ATTACK_CATALOGUE_PATH",
    )
    detections_path: str = Field(
        default="../data/detections",
        alias="DETECTIONS_PATH",
    )
    canonical_schema_path: str = Field(
        default="../data/schema/canonical_fields.json",
        alias="CANONICAL_SCHEMA_PATH",
    )
    data_components_path: str = Field(
        default="../data/attack/data_components.json",
        alias="DATA_COMPONENTS_PATH",
    )
    dossier_path: str = Field(
        default=".cache/investigation_dossier.json",
        alias="DOSSIER_PATH",
    )
    investigation_llm: bool = Field(default=True, alias="INVESTIGATION_LLM")

    def resolve_path(self, path_str: str) -> Path:
        path = Path(path_str)
        if path.is_absolute():
            return path
        return (_BACKEND_ROOT / path).resolve()


@lru_cache
def get_settings() -> Settings:
    return Settings()
