"""Plain-SQL migration runner: applies app/migrations/NNN_name.sql in order."""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path

import psycopg
from psycopg import sql

from app.config import get_settings

log = logging.getLogger("trailops.migrate")
MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"
APP_ROLE = "trailops_app"


def _post_steps() -> dict[str, Callable[[psycopg.Connection], object]]:
    """Python steps that run right after a migration file, inside the same transaction."""
    from app.db.chain_migration import backfill_audit_chain

    return {"006_audit_hash_chain.sql": backfill_audit_chain}


def migrate(dsn: str, directory: Path = MIGRATIONS_DIR, app_role_password: str = "") -> list[str]:
    """Apply pending migrations; each file runs in its own transaction. Returns applied names.

    If ``app_role_password`` is given, it is set on the application role afterwards (the role itself is
    created by the migration, without a password, so no secret lives in git).
    """
    applied_now: list[str] = []
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            "name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())"
        )
        done = {r[0] for r in conn.execute("SELECT name FROM schema_migrations")}
        for path in sorted(directory.glob("[0-9][0-9][0-9]_*.sql")):
            if path.name in done:
                continue
            script = path.read_text(encoding="utf-8")
            with conn.transaction():
                conn.execute(script)  # type: ignore[arg-type]
                post_step = _post_steps().get(path.name)
                if post_step is not None:
                    post_step(conn)
                conn.execute("INSERT INTO schema_migrations (name) VALUES (%s)", (path.name,))
            log.info("applied %s", path.name)
            applied_now.append(path.name)
        if app_role_password:
            exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (APP_ROLE,)).fetchone()
            if exists:
                conn.execute(
                    sql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD {}").format(
                        sql.Identifier(APP_ROLE), sql.Literal(app_role_password)
                    )
                )
    return applied_now


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    settings = get_settings()
    applied = migrate(settings.dsn, app_role_password=settings.app_db_password)
    print(f"Applied {len(applied)} migration(s): {', '.join(applied) or 'none (up to date)'}")


if __name__ == "__main__":
    main()
