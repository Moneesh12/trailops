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
from app.rules_repo import seed_rule_versions

# Roles are cluster-wide: setting a different password here would break a running dev stack that shares this
# Postgres. Reuse the configured APP_DB_PASSWORD when there is one; CI (no .env) falls back to a test value.
APP_TEST_PASSWORD = "app-role-test-password"


def app_role_password(settings: Settings) -> str:
    return settings.app_db_password or APP_TEST_PASSWORD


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
    migrate(_dsn(pg_settings, TEMPLATE_DB), app_role_password=app_role_password(pg_settings))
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
        app_dsn=_dsn(pg_settings, name, "trailops_app", app_role_password(pg_settings)),
    )
    with psycopg.connect(admin, autocommit=True) as conn:
        conn.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))


# ----------------------------------------------------------------------------- API fixtures
PASSWORDS = {
    "analyst1": "pw-analyst1",
    "analyst2": "pw-analyst2",
    "manager1": "pw-manager1",
    "manager2": "pw-manager2",
}
ROLES = {"analyst1": "analyst", "analyst2": "analyst", "manager1": "manager", "manager2": "manager"}
TEST_JWT_SECRET = "test-jwt-secret-0123456789-abcdefghij"


@pytest.fixture(scope="session")
def password_hashes() -> dict[str, str]:
    from tests.pw import hash_password_for_tests

    return {u: hash_password_for_tests(p) for u, p in PASSWORDS.items()}


@pytest.fixture
def seeded(db: TestDb, password_hashes: dict[str, str]) -> TestDb:
    with psycopg.connect(db.owner_dsn) as conn:
        seed_rule_versions(conn)
        for username, hashed in password_hashes.items():
            conn.execute(
                "INSERT INTO users (username, role, password_hash) VALUES (%s, %s, %s)",
                (username, ROLES[username], hashed),
            )
    return db


@pytest.fixture
def remediator():
    from app.remediation import FakeRemediator

    return FakeRemediator()


class FlakyStore:
    """A rule store that can be told to fail (to test publish failure and retry)."""

    def __init__(self, inner):
        self.inner = inner
        self.fail = False
        self.published: list[dict] = []

    def load(self):
        return self.inner.load()

    def publish(self, doc):
        if self.fail:
            raise OSError("rule store unavailable")
        self.published.append(doc)
        return self.inner.publish(doc)


@pytest.fixture
def rule_services(tmp_path):
    """Rule store (a file under tmp) and a backtest corpus (the test fixtures copied into tmp)."""
    from app.rules_service import RuleServices
    from detector.adapters.local import DirectoriesSource, LocalFileRuleStore
    from detector.corpus import seed_corpus_from
    from tests.conftest import FIXTURES

    corpus_dir = tmp_path / "corpus"
    seed_corpus_from(FIXTURES, corpus_dir)
    store = FlakyStore(LocalFileRuleStore(tmp_path / "rules" / "active.json"))
    return RuleServices(store, DirectoriesSource([corpus_dir]), backtest_timeout=10.0)


@pytest.fixture
def anchor_store(tmp_path):
    """Audit-chain anchors in a temp folder (never the dev stack's var/anchors)."""
    from app.audit_anchors import LocalAnchorStore

    return LocalAnchorStore(tmp_path / "anchors")


@pytest.fixture
def client(seeded: TestDb, remediator, rule_services, anchor_store):
    from fastapi.testclient import TestClient

    from app.main import create_app

    settings = Settings(
        jwt_secret=TEST_JWT_SECRET,
        trailops_mode="local",
        app_db_password="unused",
        web_origin="http://127.0.0.1:5173",
    )
    app = create_app(
        settings=settings,
        dsn=seeded.app_dsn,
        remediator=remediator,
        rule_services=rule_services,
        anchor_store=anchor_store,
    )
    with TestClient(app) as test_client:
        test_client.db = seeded  # type: ignore[attr-defined]
        test_client.anchor_store = anchor_store  # type: ignore[attr-defined]
        test_client.rule_services = rule_services  # type: ignore[attr-defined]
        yield test_client


@pytest.fixture
def auth(client):
    """auth("manager1") -> Authorization headers for that seeded user."""

    def _auth(username: str) -> dict[str, str]:
        resp = client.post("/api/auth/login", json={"username": username, "password": PASSWORDS[username]})
        assert resp.status_code == 200, resp.text
        return {"Authorization": f"Bearer {resp.json()['access_token']}"}

    return _auth


@pytest.fixture
def make_incident(client):
    """make_incident(fixture_name) -> list of created incident ids, using the real detector."""
    from app.incident_store import insert_incident
    from detector.parser import parse_file
    from tests.conftest import FIXTURES
    from tests.unit.helpers import make_detector

    def _make(fixture: str = "scenario_attack.json") -> dict[str, int]:
        messages = make_detector().process_events(parse_file(FIXTURES / fixture))
        ids: dict[str, int] = {}
        with psycopg.connect(client.db.app_dsn, row_factory=__import__("psycopg").rows.dict_row) as conn:
            for msg in messages:
                new_id = insert_incident(conn, msg.to_dict())
                if new_id is not None:
                    ids[msg.rule_id] = new_id
        return ids

    return _make
