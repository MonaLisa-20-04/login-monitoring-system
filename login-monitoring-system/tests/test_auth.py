from datetime import timedelta

from app.database import get_db
from app.utils.timeutil import to_str, utcnow
from tests.conftest import GOOD_PW, login, query, register


def test_register_hashes_password_and_first_user_is_admin(client, app):
    assert register(client, "alice").status_code == 302
    register(client, "bob")
    users = query(app, "SELECT username, password_hash, role FROM users ORDER BY id")
    assert users[0]["role"] == "admin" and users[1]["role"] == "user"
    assert GOOD_PW not in users[0]["password_hash"]


def test_register_rejects_weak_password_and_bad_username(client):
    assert register(client, "alice", password="weak").status_code == 400
    assert register(client, "a b!", password=GOOD_PW).status_code == 400


def test_duplicate_username_rejected(client):
    register(client, "alice")
    assert register(client, "ALICE", email="other@example.com").status_code == 400


def test_login_success_is_logged(client, app):
    register(client, "alice")
    assert login(client, "alice", GOOD_PW).status_code == 302
    row = query(app, "SELECT * FROM login_attempts")[0]
    assert row["status"] == "Success" and row["ip_address"] == "10.0.0.1"


def test_wrong_password_and_unknown_user_give_same_message(client, app):
    register(client, "alice")
    a = login(client, "alice", "WrongPass1")
    b = login(client, "nobody", "WrongPass1")
    assert a.status_code == b.status_code == 401
    assert b"Invalid username or password" in a.data and b"Invalid username or password" in b.data
    reasons = [r["failure_reason"] for r in query(app, "SELECT failure_reason FROM login_attempts ORDER BY id")]
    assert reasons == ["Invalid password", "Unknown username"]


def test_lockout_after_threshold_and_correct_password_rejected(client, app):
    register(client, "alice")
    for _ in range(5):
        login(client, "alice", "WrongPass1")
    resp = login(client, "alice", GOOD_PW)           # correct password, but locked
    assert resp.status_code == 401 and b"locked" in resp.data
    assert query(app, "SELECT locked_until FROM users")[0]["locked_until"]
    events = query(app, "SELECT event_type FROM lockout_events")
    assert [e["event_type"] for e in events] == ["lock"]
    assert query(app, "SELECT 1 FROM security_alerts WHERE alert_type = 'Account Locked'")


def test_automatic_unlock_after_period(client, app):
    register(client, "alice")
    for _ in range(5):
        login(client, "alice", "WrongPass1")
    with app.app_context():                           # pretend the lock expired
        get_db().execute("UPDATE users SET locked_until = ?", (to_str(utcnow() - timedelta(minutes=1)),))
        get_db().commit()
    assert login(client, "alice", GOOD_PW).status_code == 302
    events = [e["event_type"] for e in query(app, "SELECT event_type FROM lockout_events ORDER BY id")]
    assert events == ["lock", "unlock"]
    assert query(app, "SELECT failed_attempts FROM users")[0]["failed_attempts"] == 0


def test_pages_require_login_and_logout_requires_post(client):
    for path in ("/dashboard", "/history", "/alerts", "/suspicious-ips", "/accounts", "/settings", "/api/dashboard"):
        assert client.get(path).status_code == 302
    assert client.get("/logout").status_code == 405


def test_client_cannot_spoof_ip_with_headers(client, app):
    register(client, "alice")
    client.post("/login", data={"username": "alice", "password": GOOD_PW},
                headers={"X-Forwarded-For": "6.6.6.6"}, environ_overrides={"REMOTE_ADDR": "10.9.9.9"})
    assert query(app, "SELECT ip_address FROM login_attempts")[0]["ip_address"] == "10.9.9.9"


def test_non_admin_cannot_unlock_or_change_settings(client):
    register(client, "admin1"); register(client, "bob")
    login(client, "bob", GOOD_PW)
    assert client.post("/accounts/1/unlock").status_code == 403
    assert client.post("/settings", data={}).status_code == 403
