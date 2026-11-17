import time

import pyotp
from conftest import PASSWORD, make_user, sign_in
from fastapi.testclient import TestClient

from app.db import SessionLocal
from app.main import app
from app.models import Session, User


def test_nothing_works_without_signing_in(client):
    for path in ("/api/alerts", "/api/overview", "/api/model", "/api/admin/users", "/api/auth/me"):
        assert client.get(path).status_code == 401, path


def test_wrong_password_and_unknown_user_look_the_same(client):
    make_user("sara")
    wrong = client.post("/api/auth/login", json={"username": "sara", "password": "wrong password!!"})
    unknown = client.post("/api/auth/login", json={"username": "nobody", "password": "wrong password!!"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_password_alone_is_not_enough(client):
    make_user("sara")
    response = client.post("/api/auth/login", json={"username": "sara", "password": PASSWORD})
    assert response.status_code == 200
    assert response.json()["stage"] == "password"
    assert client.get("/api/alerts").status_code == 401


def test_full_sign_in_then_second_sign_in_needs_a_code(client):
    make_user("sara")
    headers = sign_in(client, "sara")
    assert client.get("/api/alerts").status_code == 200
    assert client.post("/api/auth/logout", headers=headers).status_code == 200
    assert client.get("/api/alerts").status_code == 401

    response = client.post("/api/auth/login", json={"username": "sara", "password": PASSWORD})
    assert response.json()["next"] == "totp"
    csrf = {"X-CSRF-Token": response.json()["csrf"]}
    assert client.post("/api/auth/totp/verify", json={"code": "000000"}, headers=csrf).status_code == 401
    # A code that was already used is refused, even though it is still inside its time window.
    used = pyotp.TOTP(headers["secret"]).at(int(time.time()))
    assert client.post("/api/auth/totp/verify", json={"code": used}, headers=csrf).status_code == 401
    fresh = pyotp.TOTP(headers["secret"]).at(int(time.time()) + 30)
    assert client.post("/api/auth/totp/verify", json={"code": fresh}, headers=csrf).status_code == 200
    assert client.get("/api/alerts").status_code == 200


def test_account_locks_after_five_wrong_passwords(client):
    make_user("sara")
    for _ in range(5):
        assert client.post("/api/auth/login", json={"username": "sara", "password": "x" * 12}).status_code == 401
    locked = client.post("/api/auth/login", json={"username": "sara", "password": PASSWORD})
    assert locked.status_code == 423


def test_disabled_account_cannot_sign_in(client):
    make_user("sara", is_active=False)
    assert client.post("/api/auth/login", json={"username": "sara", "password": PASSWORD}).status_code == 401


def test_changes_need_the_csrf_token(client):
    make_user("sara")
    headers = sign_in(client, "sara")
    assert client.post("/api/auth/logout").status_code == 403
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": "wrong"}).status_code == 403
    assert client.post("/api/auth/logout", headers=headers).status_code == 200


def test_session_ends_after_inactivity(client):
    make_user("sara")
    sign_in(client, "sara")
    with SessionLocal() as db:
        session = db.query(Session).one()
        session.last_seen_at = session.last_seen_at.replace(year=session.last_seen_at.year - 1)
        db.commit()
    assert client.get("/api/alerts").status_code == 401


def test_temporary_password_must_be_replaced_first(client):
    make_user("sara", must_change_password=True)
    headers = sign_in(client, "sara")
    assert client.get("/api/alerts").status_code == 403
    short = client.post("/api/auth/change-password", headers=headers,
                        json={"current_password": PASSWORD, "new_password": "short"})
    assert short.status_code == 422
    ok = client.post("/api/auth/change-password", headers=headers,
                     json={"current_password": PASSWORD, "new_password": "a much longer new password"})
    assert ok.status_code == 200
    assert client.get("/api/alerts").status_code == 200


def test_passwords_and_secrets_are_not_stored_in_plain_text(client):
    make_user("sara")
    headers = sign_in(client, "sara")
    with SessionLocal() as db:
        user = db.query(User).one()
        assert user.password_hash.startswith("$argon2id$")
        assert PASSWORD not in user.password_hash
        assert headers["secret"] not in user.totp_secret_enc
        cookie = client.cookies.get("igp_session")
        assert db.query(Session).one().token_hash != cookie


def test_session_cookie_is_protected(client):
    make_user("sara")
    response = client.post("/api/auth/login", json={"username": "sara", "password": PASSWORD})
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_api_docs_are_switched_off():
    with TestClient(app) as fresh:
        assert fresh.get("/docs").status_code == 404
        assert fresh.get("/openapi.json").status_code == 404
