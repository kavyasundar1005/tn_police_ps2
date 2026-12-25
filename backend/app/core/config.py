import os
import secrets
import warnings
from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_dev_secret() -> str:
    """Return an ephemeral secret only when running in local dev/test without env."""
    env = os.getenv("APP_ENV", "development").lower()
    if env in ("production", "prod"):
        raise RuntimeError(
            "JWT_SECRET_KEY must be explicitly set via environment in production."
        )
    warnings.warn(
        "JWT_SECRET_KEY is not set; generating ephemeral key for non-production session.",
        RuntimeWarning,
        stacklevel=2,
    )
    return secrets.token_urlsafe(48)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_ENV: str = "development"
    APP_VERSION: str = "0.1.0"
    APP_NAME: str = "Cyber Patrolling & Digital Intelligence"

    DATABASE_URL: str = "sqlite:///./data/cpdi_dev.db"
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"

    JWT_SECRET_KEY: str = ""
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 480

    BOOTSTRAP_ADMIN_USERNAME: str = ""
    BOOTSTRAP_ADMIN_PASSWORD: str = ""
    BOOTSTRAP_ADMIN_EMAIL: str = "admin@local.invalid"

    STORAGE_DIR: str = "./data"
    UPLOAD_DIR: str = "./data/uploads"
    EVIDENCE_DIR: str = "./data/evidence"
    MAX_UPLOAD_MB: int = 25

    OLLAMA_ENABLED: bool = False
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "qwen2.5:3b-instruct"
    OLLAMA_TIMEOUT_SECONDS: int = 30

    DEMO_ALLOWLIST_ENABLED: bool = False
    DEMO_ALLOWLIST_DOMAINS: str = ""

    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    def model_post_init(self, __context) -> None:
        if not self.JWT_SECRET_KEY or self.JWT_SECRET_KEY.startswith("CHANGE_ME"):
            object.__setattr__(self, "JWT_SECRET_KEY", _default_dev_secret())
        Path(self.STORAGE_DIR).mkdir(parents=True, exist_ok=True)
        Path(self.UPLOAD_DIR).mkdir(parents=True, exist_ok=True)
        Path(self.EVIDENCE_DIR).mkdir(parents=True, exist_ok=True)

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def max_upload_bytes(self) -> int:
        return self.MAX_UPLOAD_MB * 1024 * 1024


@lru_cache
def get_settings() -> Settings:
    return Settings()
