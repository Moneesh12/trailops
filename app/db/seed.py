"""Seed users analyst1, analyst2, manager1 (passwords from .env). No fake incidents."""

from __future__ import annotations

import logging

import bcrypt
import psycopg

from app.config import ROOT, Settings, get_settings
from app.db.audit import append_audit
from app.db.conn import connect
from app.rules_repo import seed_rule_versions
from detector.corpus import seed_corpus_from
from detector.factory import CORPUS_DIR

log = logging.getLogger("trailops.seed")


def hash_password(password: str) -> str:
    """bcrypt hash of a password."""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("ascii")


def seed_users(conn: psycopg.Connection, users: list[tuple[str, str, str]]) -> list[str]:
    """Insert (username, role, password) users that do not exist yet. Returns created usernames."""
    created: list[str] = []
    for username, role, password in users:
        if not password:
            raise ValueError(f"no seed password configured for {username}")
        row = conn.execute(
            "INSERT INTO users (username, role, password_hash) VALUES (%s, %s, %s) "
            "ON CONFLICT (username) DO NOTHING RETURNING id",
            (username, role, hash_password(password)),
        ).fetchone()
        if row:
            created.append(username)
            append_audit(
                conn, "system", "user.seeded", f"user:{row['id']}", None,
                {"username": username, "role": role}, "initial seed",
            )  # fmt: skip
    return created


def seed(settings: Settings) -> list[str]:
    """Seed the three standard users using the owner connection."""
    users = [
        ("analyst1", "analyst", settings.seed_analyst1_password),
        ("analyst2", "analyst", settings.seed_analyst2_password),
        ("manager1", "manager", settings.seed_manager1_password),
    ]
    with connect(settings.dsn) as conn:
        created = seed_users(conn, users)
        seed_rule_versions(conn)  # version 1 of every rule from the bundled YAML (idempotent)
        return created


def seed_backtest_corpus() -> int:
    """Copy the test fixtures into ``var/corpus`` (the backtest corpus; mounted into the API container)."""
    fixtures = ROOT / "tests" / "fixtures"
    if not fixtures.is_dir():  # e.g. a container without the tests folder: nothing to copy
        return 0
    return seed_corpus_from(fixtures, ROOT / CORPUS_DIR)


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    created = seed(get_settings())
    print(f"Seeded users: {', '.join(created) or 'none (already present)'}")
    print(f"Backtest corpus: {seed_backtest_corpus()} new file(s) copied to {CORPUS_DIR}")


if __name__ == "__main__":
    main()
