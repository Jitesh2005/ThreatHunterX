"""
ThreatHunterX Configuration Module

Centralized configuration using Pydantic Settings.

All environment variables should be defined in the
project's .env file.
"""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings."""

    APP_NAME: str = "ThreatHunterX"
    APP_VERSION: str = "0.1.0-alpha"
    API_PREFIX: str = "/api/v1"

    HOST: str = "127.0.0.1"
    PORT: int = 8000

    DATABASE_URL: str = "sqlite:///./threathunterx.db"

    LOG_LEVEL: str = "INFO"

    OLLAMA_URL: str = "http://localhost:11434"

    model_config = SettingsConfigDict(
        env_file=".env",
        case_sensitive=True,
    )


@lru_cache
def get_settings() -> Settings:
    """
    Return cached application settings.

    The settings object is loaded only once during
    application startup.
    """
    return Settings()


settings = get_settings()