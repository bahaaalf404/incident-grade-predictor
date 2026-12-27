"""Sign-in without a password (demo setting): off by default, local network only."""
import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.main import app
from conftest import make_user

HEADER = {"X-Auto-Sign-In": "1"}


@pytest.fixture
def demo(monkeypatch):
    monkeypatch.setattr(get_settings(), "auto_sign_in_user", "demo")


def at(ip: str) -> TestClient:
    return TestClient(app, client=(ip, 50000))


def test_off_by_default():
    make_user("demo", role="admin")
    client = at("127.0.0.1")
    assert client.get("/api/auth/options").json() == {"auto_sign_in": False}
    assert client.post("/api/auth/auto", headers=HEADER).status_code == 404
    assert client.get("/api/auth/me").status_code == 401


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "::1"])
def test_signs_in_from_the_local_network(demo, ip):
    make_user("demo", role="admin")
    client = at(ip)
    assert client.get("/api/auth/options").json() == {"auto_sign_in": True}
    answer = client.post("/api/auth/auto", headers=HEADER)
    assert answer.status_code == 200
    assert answer.json()["user"]["username"] == "demo"
    assert client.get("/api/admin/users").status_code == 200


def test_refused_from_the_internet(demo):
    make_user("demo", role="admin")
    client = at("8.8.8.8")
    assert client.get("/api/auth/options").json() == {"auto_sign_in": False}
    assert client.post("/api/auth/auto", headers=HEADER).status_code == 404


def test_needs_the_header_and_an_active_account(demo):
    make_user("demo", role="admin", is_active=False)
    client = at("127.0.0.1")
    assert client.post("/api/auth/auto").status_code == 404
    assert client.post("/api/auth/auto", headers=HEADER).status_code == 404


@pytest.mark.parametrize("header", ["X-Forwarded-For", "CF-Connecting-IP", "Forwarded", "X-Real-IP"])
def test_refused_through_a_tunnel_or_hosting_service(demo, header):
    make_user("demo", role="admin")
    client = at("127.0.0.1")
    headers = {**HEADER, header: "10.0.0.5"}
    assert client.get("/api/auth/options", headers=headers).json() == {"auto_sign_in": False}
    assert client.post("/api/auth/auto", headers=headers).status_code == 404
