"""
ThreatHunterX Configuration Module.

Centralized application configuration using Pydantic Settings.
"""

# ---------------------------------------------------------
# Standard Library
# ---------------------------------------------------------

from functools import lru_cache

# ---------------------------------------------------------
# Third-Party
# ---------------------------------------------------------

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    Application configuration.
    """

    APP_NAME: str = "ThreatHunterX"
    APP_VERSION: str = "0.1.0-alpha"

    API_PREFIX: str = "/api/v1"

    HOST: str = "127.0.0.1"
    PORT: int = 8000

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
    """
    return Settings()


settings = get_settings()