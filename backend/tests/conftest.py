from __future__ import annotations

import os
from collections.abc import Generator
from pathlib import Path

from sqlalchemy.engine import make_url

# Tests MUST run against PostgreSQL.  SQLite is no longer accepted as a
# substitute for the real database constraints/behaviour.
TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
if not TEST_DATABASE_URL:
    raise RuntimeError(
        "TEST_DATABASE_URL is required. Example:\n"
        "  postgresql+psycopg://firewall:<password>@localhost:5433/llm_firewall_test"
    )

_ROOT = Path(__file__).resolve().parents[2]
os.environ.setdefault("DATA_ROOT", str(_ROOT / "data"))
os.environ.setdefault("SAMPLE_DIR", str(_ROOT / "data" / "test_samples"))
os.environ.setdefault("CORAZA_AUDIT_LOG", str(_ROOT / "data" / "raw" / "coraza" / "audit.log"))

test_url = make_url(TEST_DATABASE_URL)
if not test_url.drivername.startswith("postgresql"):
    raise RuntimeError("TEST_DATABASE_URL must use a PostgreSQL driver")
if not test_url.database or not test_url.database.endswith("_test"):
    raise RuntimeError(
        f"Refusing to run tests against database {test_url.database!r}: "
        "the database name must end with '_test'"
    )
if test_url.database in {"llm_firewall", "postgres"}:
    raise RuntimeError("Refusing to run tests against a development/system database")

# Settings/engine read DATABASE_URL at import time.  Point it at the isolated
# test database before importing backend modules.
os.environ["DATABASE_URL"] = TEST_DATABASE_URL
os.environ["CORS_ORIGINS"] = "http://testserver"
os.environ["ENVIRONMENT"] = "test"
os.environ["FIREWALL_MODE"] = "legacy"
os.environ["LOG_LEVEL"] = "WARNING"
os.environ["POLICY_WHITELIST"] = "127.0.0.0/8,10.0.0.1/32"

import pytest
from fastapi.testclient import TestClient

import backend.models  # noqa: F401 - register SecurityEvent on Base.metadata
from backend.db.base import Base
from backend.db.session import SessionLocal, engine, get_db
from backend.main import app

print(f"[tests] PostgreSQL test database: {test_url.database}")


@pytest.fixture(scope="session", autouse=True)
def assert_test_database() -> None:
    with engine.connect() as connection:
        current = connection.exec_driver_sql("SELECT current_database()").scalar_one()
    if current != test_url.database or not str(current).endswith("_test"):
        raise RuntimeError(f"Connected database {current!r} is not the isolated test database")


@pytest.fixture(autouse=True)
def fresh_database() -> Generator[None, None, None]:
    # Safe: conftest has already verified the database name ends with _test.
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield


@pytest.fixture()
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def client() -> Generator[TestClient, None, None]:
    def override_get_db():
        session = SessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
