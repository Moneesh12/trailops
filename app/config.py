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
    app_db_password: str = Field(default="", repr=False)
    jwt_secret: str = Field(default="", repr=False)
    web_origin: str = "http://127.0.0.1:5173"
    seed_analyst1_password: str = Field(default="", repr=False)
    seed_analyst2_password: str = Field(default="", repr=False)
    seed_manager1_password: str = Field(default="", repr=False)
    spool_dir: str = "var/spool"
    incident_queue_url: str = ""
    incident_dlq_url: str = ""
    rules_bucket: str = ""  # aws mode: versioned S3 bucket holding the active ruleset
    rules_key: str = "rules/active.json"
    corpus_bucket: str = ""  # aws mode: CloudTrail bucket used as the backtest corpus
    corpus_prefix: str = "AWSLogs/"
    backtest_timeout_seconds: float = 10.0
    # Part 16: anchors of the audit chain head, kept outside the database
    anchor_dir: str = "var/anchors"
    anchor_bucket: str = ""  # aws mode: S3 bucket created with Object Lock enabled
    anchor_prefix: str = "audit-anchors/"
    anchor_retain_days: int = Field(default=1, ge=0, le=3650)
    anchor_interval_seconds: int = Field(default=900, ge=10, le=86400)

    @property
    def app_dsn(self) -> str:
        """Connection string for the least-privilege application role (audit_log: INSERT/SELECT only)."""
        if not self.app_db_password:
            raise RuntimeError("APP_DB_PASSWORD is not set; run `python tasks.py setup`")
        return (
            f"host={self.postgres_host} port={self.postgres_port} dbname={self.postgres_db} "
            f"user=trailops_app password={self.app_db_password} connect_timeout=5"
        )

    @property
    def dsn(self) -> str:
        """Owner connection string for migrations/seed (password included; never log this)."""
        return (
            f"host={self.postgres_host} port={self.postgres_port} dbname={self.postgres_db} "
            f"user={self.postgres_user} password={self.postgres_password} connect_timeout=5"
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
