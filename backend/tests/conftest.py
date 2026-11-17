"""Test setup: a throw-away SQLite database, no syslog listener."""
import os
import tempfile
import time

_tmp = tempfile.mkdtemp(prefix="igp-tests-")
os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(_tmp, "test.db").replace("\\", "/")
os.environ["APP_SECRET_KEY"] = "test-only-secret-key-that-is-long-enough-0123456789"
os.environ["SYSLOG_ENABLED"] = "false"

import pyotp  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.db import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import User  # noqa: E402
from app.security import hash_password  # noqa: E402

PASSWORD = "correct horse battery 1"


@pytest.fixture(autouse=True)
def clean_database():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def make_user(username: str, role: str = "analyst", **fields) -> None:
    with SessionLocal() as db:
        db.add(User(username=username, role=role, password_hash=hash_password(PASSWORD), **fields))
        db.commit()


def sign_in(client: TestClient, username: str, password: str = PASSWORD) -> dict:
    """Full sign-in, adding an authenticator on the way. Returns headers for later requests."""
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    headers = {"X-CSRF-Token": response.json()["csrf"]}
    assert response.json()["next"] == "enroll"
    secret = client.get("/api/auth/totp/setup").json()["secret"]
    code = pyotp.TOTP(secret).at(int(time.time()))
    response = client.post("/api/auth/totp/enable", json={"code": code}, headers=headers)
    assert response.status_code == 200, response.text
    assert response.json()["stage"] == "full"
    return {"X-CSRF-Token": response.json()["csrf"], "secret": secret}
