"""Plain-SQL migration runner: applies app/migrations/NNN_name.sql in order."""

from __future__ import annotations

import logging
from pathlib import Path

import psycopg

from app.config import get_settings

log = logging.getLogger("trailops.migrate")
MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"


def migrate(dsn: str, directory: Path = MIGRATIONS_DIR) -> list[str]:
    """Apply pending migrations; each file runs in its own transaction. Returns applied names."""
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
            sql = path.read_text(encoding="utf-8")
            with conn.transaction():
                conn.execute(sql)  # type: ignore[arg-type]
                conn.execute("INSERT INTO schema_migrations (name) VALUES (%s)", (path.name,))
            log.info("applied %s", path.name)
            applied_now.append(path.name)
    return applied_now


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    applied = migrate(get_settings().dsn)
    print(f"Applied {len(applied)} migration(s): {', '.join(applied) or 'none (up to date)'}")


if __name__ == "__main__":
    main()
