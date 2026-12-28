import json

from conftest import make_user, sign_in
from fastapi.testclient import TestClient

from app.config import get_settings
from app.db import SessionLocal
from app.main import app
from app.services import ingest_alert


def add_alert(incident_id: str, category: str, **extra) -> str:
    with SessionLocal() as db:
        return ingest_alert(db, {"incident_id": incident_id, "category": category, **extra}, "test-host")


def test_queue_puts_the_most_likely_real_attack_first(client):
    make_user("sara")
    sign_in(client, "sara")
    add_alert("inc-1", "UnwantedSoftware")
    add_alert("inc-2", "Ransomware", evidence_count=9, alert_count=5)
    add_alert("inc-3", "Malware")
    items = client.get("/api/alerts").json()["items"]
    assert [i["external_id"] for i in items][0] == "inc-2"
    priorities = [i["priority"] for i in items]
    assert priorities == sorted(priorities, reverse=True)
    assert all(0 <= p <= 100 for p in priorities)


def test_same_alert_twice_is_stored_once_and_bad_alerts_are_refused(client):
    assert add_alert("inc-1", "Malware") == "accepted"
    assert add_alert("inc-1", "Malware") == "duplicate"
    for bad in ({"category": "Malware"}, {"incident_id": "x", "category": "<script>"},
                {"incident_id": "x", "category": "Malware", "alert_count": -1}):
        try:
            with SessionLocal() as db:
                ingest_alert(db, bad)
            raise AssertionError("bad alert was accepted")
        except ValueError:
            pass


def test_verdict_closes_the_alert_and_feeds_the_overview(client):
    make_user("sara")
    headers = sign_in(client, "sara")
    add_alert("inc-1", "Ransomware", evidence_count=9, alert_count=5)
    add_alert("inc-2", "UnwantedSoftware")
    first, second = client.get("/api/alerts").json()["items"]

    detail = client.get(f"/api/alerts/{first['id']}").json()
    assert set(detail["probabilities"]) == {"TruePositive", "BenignPositive", "FalsePositive"}
    assert abs(sum(detail["probabilities"].values()) - 1) < 0.01

    agree = client.post(f"/api/alerts/{first['id']}/verdict", headers=headers,
                        json={"grade": first["predicted_grade"], "note": "confirmed"})
    assert agree.status_code == 200 and agree.json()["status"] == "closed"
    again = client.post(f"/api/alerts/{first['id']}/verdict", headers=headers,
                        json={"grade": "FalsePositive"})
    assert again.status_code == 409
    other = "TruePositive" if second["predicted_grade"] != "TruePositive" else "FalsePositive"
    client.post(f"/api/alerts/{second['id']}/verdict", headers=headers, json={"grade": other})

    numbers = client.get("/api/overview").json()
    assert numbers["total"] == 2 and numbers["open"] == 0 and numbers["closed"] == 2
    assert numbers["agreed"] == 1 and numbers["agreement_rate"] == 0.5
    assert numbers["scorer_is_placeholder"] is True
    assert client.get("/api/alerts?status=closed").json()["total"] == 2


def test_model_page_says_it_is_a_placeholder(client):
    make_user("sara")
    sign_in(client, "sara")
    info = client.get("/api/model").json()
    assert info["is_placeholder"] is True and info["factors"]


def test_analyst_cannot_use_admin_pages(client):
    make_user("sara")
    headers = sign_in(client, "sara")
    assert client.get("/api/admin/users").status_code == 403
    assert client.get("/api/admin/activity").status_code == 403
    assert client.get("/api/admin/connector").status_code == 403
    assert client.post("/api/admin/demo/reset", headers=headers, json={"confirm": "RESET"}).status_code == 403
    assert client.post("/api/admin/demo/add", headers=headers).status_code == 403
    assert client.post("/api/admin/users", headers=headers,
                       json={"username": "eve", "role": "admin", "password": "a long password 123"}).status_code == 403


def test_admin_manages_users(client):
    make_user("boss", role="admin")
    headers = sign_in(client, "boss")
    created = client.post("/api/admin/users", headers=headers,
                          json={"username": "Sara", "role": "analyst", "password": "temporary pass 123"})
    assert created.status_code == 201
    sara = created.json()
    assert sara["username"] == "sara" and sara["must_change_password"] is True
    assert client.post("/api/admin/users", headers=headers,
                       json={"username": "sara", "role": "analyst", "password": "temporary pass 123"}).status_code == 409
    assert client.post("/api/admin/users", headers=headers,
                       json={"username": "bad name", "role": "analyst", "password": "temporary pass 123"}).status_code == 422
    assert client.post("/api/admin/users", headers=headers,
                       json={"username": "omar", "role": "analyst", "password": "short"}).status_code == 422

    disabled = client.patch(f"/api/admin/users/{sara['id']}", headers=headers, json={"is_active": False})
    assert disabled.json()["is_active"] is False
    with TestClient(app) as other:
        assert other.post("/api/auth/login",
                          json={"username": "sara", "password": "temporary pass 123"}).status_code == 401

    promoted = client.patch(f"/api/admin/users/{sara['id']}", headers=headers,
                            json={"is_active": True, "role": "admin"})
    assert promoted.json()["role"] == "admin"
    reset = client.post(f"/api/admin/users/{sara['id']}/reset-password", headers=headers,
                        json={"new_password": "another temp pass 9"})
    assert reset.status_code == 200


def test_the_only_admin_cannot_be_removed(client):
    make_user("boss", role="admin")
    headers = sign_in(client, "boss")
    me = client.get("/api/auth/me").json()["user"]["id"]
    assert client.patch(f"/api/admin/users/{me}", headers=headers, json={"is_active": False}).status_code == 409
    assert client.patch(f"/api/admin/users/{me}", headers=headers, json={"role": "analyst"}).status_code == 409


def test_admin_resets_demo_data_and_reads_the_activity_log(client):
    make_user("boss", role="admin")
    headers = sign_in(client, "boss")
    add_alert("inc-1", "Malware")
    assert client.post("/api/admin/demo/reset", headers=headers, json={"confirm": "no"}).status_code == 422
    assert client.post("/api/admin/demo/reset", headers=headers, json={"confirm": "RESET"}).json()["removed"] == 1
    assert client.get("/api/alerts").json()["total"] == 0
    actions = [row["action"] for row in client.get("/api/admin/activity").json()["items"]]
    assert "signed_in" in actions and "demo_data_reset" in actions
    assert client.get("/api/admin/connector").json() == {"enabled": False}


def test_admin_adds_50_test_incidents_per_click(client, monkeypatch, tmp_path):
    make_user("boss", role="admin")
    headers = sign_in(client, "boss")
    pool = tmp_path / "pool.jsonl"
    monkeypatch.setattr(get_settings(), "test_pool_file", pool)
    assert client.post("/api/admin/demo/add", headers=headers).json()["detail"] == "test_data_missing"

    seen = "2024-06-10T05:51:50+00:00"
    pool.write_text("".join(json.dumps({"incident_id": f"pool-{n}", "category": "Malware", "first_seen": seen,
                                        "last_seen": seen}) + "\n" for n in range(120)), encoding="utf-8")
    assert client.post("/api/admin/demo/add").status_code == 403  # refused without the CSRF token
    for expected, total in ((50, 50), (50, 100), (20, 120)):  # never the same incident twice
        result = client.post("/api/admin/demo/add", headers=headers).json()
        assert result["added"] == expected == sum(result["by_predicted_grade"].values())
        assert client.get("/api/overview").json()["total"] == total
    assert client.post("/api/admin/demo/add", headers=headers).json()["detail"] == "test_data_used_up"

    # After clearing, the same incidents can be used again.
    assert client.post("/api/admin/demo/reset", headers=headers, json={"confirm": "RESET"}).json()["removed"] == 120
    assert client.post("/api/admin/demo/add", headers=headers).json()["added"] == 50
