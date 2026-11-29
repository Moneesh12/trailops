"""Integration fixtures: a Postgres template DB with migrations, cloned per test."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass

import psycopg
import pytest
from psycopg import sql

from app.config import Settings, get_settings
from app.db.migrate import migrate

APP_TEST_PASSWORD = "app-role-test-password"  # test-only value, role exists only in the local container
TEMPLATE_DB = "trailops_test_template"


@dataclass
class TestDb:
    """Connection strings for one throw-away database."""

    __test__ = False
    name: str
    owner_dsn: str
    app_dsn: str


def _dsn(settings: Settings, dbname: str, user: str | None = None, password: str | None = None) -> str:
    return (
        f"host={settings.postgres_host} port={settings.postgres_port} dbname={dbname} "
        f"user={user or settings.postgres_user} password={password or settings.postgres_password}"
    )


@pytest.fixture(scope="session")
def pg_settings() -> Settings:
    settings = get_settings()
    try:
        with psycopg.connect(_dsn(settings, "postgres"), connect_timeout=3):
            pass
    except psycopg.OperationalError as exc:  # pragma: no cover - environment dependent
        pytest.skip(f"Postgres not reachable (run `python tasks.py test --integration`): {exc}")
    return settings


@pytest.fixture(scope="session")
def template_db(pg_settings: Settings) -> str:
    admin = _dsn(pg_settings, "postgres")
    with psycopg.connect(admin, autocommit=True) as conn:
        conn.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(TEMPLATE_DB)))
        conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(TEMPLATE_DB)))
    migrate(_dsn(pg_settings, TEMPLATE_DB), app_role_password=APP_TEST_PASSWORD)
    return TEMPLATE_DB


@pytest.fixture
def db(pg_settings: Settings, template_db: str) -> Iterator[TestDb]:
    """A fresh migrated database per test (cloned from the template)."""
    name = f"trailops_t_{uuid.uuid4().hex[:12]}"
    admin = _dsn(pg_settings, "postgres")
    with psycopg.connect(admin, autocommit=True) as conn:
        conn.execute(
            sql.SQL("CREATE DATABASE {} TEMPLATE {}").format(
                sql.Identifier(name), sql.Identifier(template_db)
            )
        )
    yield TestDb(
        name=name,
        owner_dsn=_dsn(pg_settings, name),
        app_dsn=_dsn(pg_settings, name, "trailops_app", APP_TEST_PASSWORD),
    )
    with psycopg.connect(admin, autocommit=True) as conn:
        conn.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))
