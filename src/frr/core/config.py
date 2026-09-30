from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="FRR_", env_file=".env", extra="ignore")

    app_name: str = "FICORE"
    environment: str = "local"
    database_url: str = "sqlite+pysqlite:///:memory:"
    jwt_secret: str = Field(default="dev-only-secret", min_length=12)
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 60
    storage_root: str = "storage/reviews"
    max_review_history: int = 10
    max_upload_bytes: int = 10 * 1024 * 1024
    ai_enabled: bool = False
    ai_provider: str = "disabled"
    ai_base_url: str = "http://127.0.0.1:11434"
    ai_model: str = "qwen3:4b-instruct"
    ai_timeout_seconds: float = 120.0
    #: Amazon Bedrock (``ai_provider = "bedrock"``): AWS credentials come from the
    #: standard AWS chain (instance/task role, env, profile) -- never from here.
    ai_region: str = ""
    bedrock_model: str = "anthropic.claude-opus-5"
    #: Longest answer the model may write, and how hard it thinks (Claude effort:
    #: low | medium | high; empty leaves the model default).
    ai_max_tokens: int = 2048
    ai_effort: str = "medium"


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
