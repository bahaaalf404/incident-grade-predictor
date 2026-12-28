"""The online demo fills its own empty database: one analyst account and the demo alerts."""
import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.config import get_settings
from app.db import SessionLocal
from app.demo_seed import seed_demo
from app.main import app
from app.models import Alert, User
from conftest import PASSWORD, make_user, sign_in

ALERT = {"category": "Malware", "first_seen": "2024-06-10T05:51:50+00:00", "last_seen": "2024-06-10T05:51:50+00:00"}


@pytest.fixture
def online(monkeypatch, tmp_path):
    file = tmp_path / "alerts.jsonl"
    file.write_text("".join(json.dumps({**ALERT, "incident_id": f"demo-{n}"}) + "\n" for n in range(3)), encoding="utf-8")
    settings = get_settings()
    monkeypatch.setattr(settings, "demo_user", "tutor")
    monkeypatch.setattr(settings, "demo_password", PASSWORD)
    monkeypatch.setattr(settings, "demo_alerts_file", file)


def count(column) -> int:
    with SessionLocal() as db:
        return db.scalar(select(func.count(column)))


def test_nothing_happens_without_the_setting():
    seed_demo()
    assert count(User.id) == 0


def test_fills_an_empty_database_once(online, client):
    seed_demo()
    seed_demo()
    assert (count(User.id), count(Alert.id)) == (1, 3)
    sign_in(client, "tutor")
    assert client.get("/api/overview").json()["total"] == 3
    assert client.get("/api/admin/users").status_code == 403


def test_leaves_a_used_database_alone(online):
    make_user("someone", role="admin")
    seed_demo()
    assert (count(User.id), count(Alert.id)) == (1, 0)


def test_can_be_an_admin(online, monkeypatch):
    monkeypatch.setattr(get_settings(), "demo_role", "admin")
    with TestClient(app) as client:  # starting the site fills the database
        sign_in(client, "tutor")
        assert client.get("/api/admin/users").status_code == 200


def test_refuses_a_weak_password(online, monkeypatch):
    monkeypatch.setattr(get_settings(), "demo_password", "")
    with pytest.raises(RuntimeError):
        seed_demo()


def test_guest_account_is_an_analyst(online, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "demo_role", "admin")
    monkeypatch.setattr(settings, "demo_guest_user", "visitor")
    monkeypatch.setattr(settings, "demo_guest_password", PASSWORD + "-guest")
    with TestClient(app) as client:  # starting the site fills the database
        assert (count(User.id), count(Alert.id)) == (2, 3)
        sign_in(client, "visitor", PASSWORD + "-guest")
        assert client.get("/api/overview").status_code == 200
        assert client.get("/api/admin/users").status_code == 403


@pytest.mark.parametrize("name, password", [("visitor", ""), ("tutor", PASSWORD), ("no spaces", PASSWORD)])
def test_refuses_a_bad_guest_account(online, monkeypatch, name, password):
    monkeypatch.setattr(get_settings(), "demo_guest_user", name)
    monkeypatch.setattr(get_settings(), "demo_guest_password", password)
    with pytest.raises(RuntimeError):
        seed_demo()
    assert count(User.id) == 0
