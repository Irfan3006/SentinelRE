from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


# Point DB & runtime directories to isolated temporary path before importing app modules
_TEST_TMP = Path(tempfile.mkdtemp(prefix="sentinelre_tests_"))
os.environ["SENTINEL_DATABASE_URL"] = f"sqlite:///{(_TEST_TMP / 'test_sentinelre.db').as_posix()}"

from app import config as app_config  # noqa: E402

app_config.DATA_DIR = _TEST_TMP
app_config.QUARANTINE_DIR = _TEST_TMP / "quarantine"
app_config.REPORTS_DIR = _TEST_TMP / "reports"
app_config.EXPORTS_DIR = _TEST_TMP / "exports"
app_config.SANDBOX_DROP_DIR = _TEST_TMP / "sandbox_exchange"

from app.database import Base, SessionLocal, engine, init_db  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(autouse=True)
def reset_database():
    Base.metadata.drop_all(bind=engine)
    init_db()
    yield


@pytest.fixture()
def db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture()
def client():
    with TestClient(app) as c:
        yield c
