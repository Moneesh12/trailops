"""Application settings read from environment (.env) and trailops.yaml."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Runtime settings. Secrets come only from the environment, never from git."""

    model_config = SettingsConfigDict(env_file=ROOT / ".env", extra="ignore")

    trailops_mode: Literal["local", "aws"] = "local"
    postgres_user: str = "trailops"
    postgres_password: str = ""
    postgres_db: str = "trailops"
    postgres_host: str = "127.0.0.1"
    postgres_port: int = 5432
    jwt_secret: str = Field(default="", repr=False)
    web_origin: str = "http://127.0.0.1:5173"
    seed_analyst1_password: str = Field(default="", repr=False)
    seed_analyst2_password: str = Field(default="", repr=False)
    seed_manager1_password: str = Field(default="", repr=False)
    spool_dir: str = "var/spool"

    @property
    def dsn(self) -> str:
        """libpq connection string (password included; never log this)."""
        return (
            f"host={self.postgres_host} port={self.postgres_port} dbname={self.postgres_db} "
            f"user={self.postgres_user} password={self.postgres_password}"
        )


@lru_cache
def get_settings() -> Settings:
    """Cached settings instance."""
    return Settings()


def load_yaml_config(path: Path | None = None) -> dict:
    """Load trailops.yaml (mode, spool dir, remediation allow-list)."""
    cfg_path = path or ROOT / "trailops.yaml"
    with open(cfg_path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}
