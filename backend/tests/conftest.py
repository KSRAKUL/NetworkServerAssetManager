import os
import sys
from datetime import date
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.update(DEMO_HISTORY_DAYS="0", ENV_FILE="none", PLATFORM_DATA_MODE="DEMO", DEMO_PASSWORD="test-only-password", ALLOWED_HOSTS="testserver",
                  CHECK_INTERVAL_MINUTES="0", LOG_LEVEL="CRITICAL")
FIXED = date(2026, 12, 22)


@pytest.fixture
def base(monkeypatch, tmp_path):
    """A fresh database per test. TEST_DATABASE_URL runs the same tests on PostgreSQL."""
    from app.core import clock, config, db
    url = os.environ.get("TEST_DATABASE_URL")
    monkeypatch.setenv("DATABASE_URL", url or f"sqlite:///{(tmp_path / 't.db').as_posix()}")
    monkeypatch.setenv("SOURCES_FILE", str(tmp_path / "sources.toml"))

    class Fixed(clock.datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(FIXED.year, FIXED.month, FIXED.day, 12, tzinfo=tz)
    monkeypatch.setattr(clock, "datetime", Fixed)
    for f in (config.settings, config.policy, config.feeds):
        f.cache_clear()
    db.reset_engine()
    if url:
        db.meta.drop_all(db.engine())
    yield tmp_path
    db.reset_engine()
    for f in (config.settings, config.policy, config.feeds):
        f.cache_clear()


@pytest.fixture
def client(base):
    from fastapi.testclient import TestClient
    from app.main import create_app
    with TestClient(create_app(), headers={"X-Requested-With": "asset-manager"}) as c:
        def sign_in(user):
            c.cookies.clear()
            r = c.post("/api/sign-in", json={"username": user, "password": "test-only-password"})
            assert r.status_code == 200, r.text
            return c
        c.sign_in = sign_in
        sign_in("analyst")
        yield c
