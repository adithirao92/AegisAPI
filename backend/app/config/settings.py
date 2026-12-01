"""Pydantic Settings for environment-based configuration."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Environment-based application configuration."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "sqlite:///./aegisapi.db"
    credential_encryption_key: str | None = None
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2"
    ollama_timeout_seconds: float = 15.0
    controlled_test_allowed_base_urls: list[str] = []
    discovery_session_ttl_seconds: int = 900
    controlled_test_context_ttl_seconds: int = 300


settings = Settings()
