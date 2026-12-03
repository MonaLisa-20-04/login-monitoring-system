from tests.conftest import GOOD_PW, login, query, register


def alert_types(app):
    return {a["alert_type"] for a in query(app, "SELECT alert_type FROM security_alerts")}


def test_brute_force_from_one_ip_raises_alert_and_flags_attempts(client, app):
    for _ in range(5):
        login(client, "ghost", "x", ip="10.0.0.9")
    assert "Brute Force (IP)" in alert_types(app)
    flagged = query(app, "SELECT COUNT(*) AS c FROM login_attempts WHERE is_suspicious = 1")[0]["c"]
    assert flagged == 5


def test_four_failures_is_not_enough(client, app):
    for _ in range(4):
        login(client, "ghost", "x", ip="10.0.0.9")
    assert "Brute Force (IP)" not in alert_types(app)


def test_repeated_username_from_many_ips(client, app):
    for i in range(5):
        login(client, "target", "x", ip=f"10.0.1.{i}")
    types = alert_types(app)
    assert "Repeated Username Attack" in types and "Brute Force (IP)" not in types


def test_multiple_usernames_from_one_ip(client, app):
    for name in ("root", "admin", "guest"):
        login(client, name, "x", ip="10.0.2.2")
    assert "Multiple Usernames from One IP" in alert_types(app)


def test_alerts_are_not_duplicated_within_window(client, app):
    for _ in range(9):
        login(client, "ghost", "x", ip="10.0.0.9")
    n = query(app, "SELECT COUNT(*) AS c FROM security_alerts WHERE alert_type = 'Brute Force (IP)'")[0]["c"]
    assert n == 1


def test_success_after_failures(client, app):
    register(client, "alice")
    for _ in range(3):
        login(client, "alice", "WrongPass1", ip="10.0.3.3")
    login(client, "alice", GOOD_PW, ip="10.0.3.3")
    assert "Success After Failures" in alert_types(app)


def test_new_ip_login(client, app):
    register(client, "alice")
    login(client, "alice", GOOD_PW, ip="10.0.4.1")
    client.post("/logout")
    client2 = client.application.test_client()
    login(client2, "alice", GOOD_PW, ip="10.0.4.2")
    assert "New IP Login" in alert_types(app)


def test_thresholds_are_configurable(client, app):
    from app.models import update_settings
    with app.app_context():
        update_settings({"ip_fail_threshold": 2})
    for _ in range(2):
        login(client, "ghost", "x", ip="10.0.5.5")
    assert "Brute Force (IP)" in alert_types(app)


def test_ui_pages_and_filters_work_for_admin(client, app):
    register(client, "alice")
    login(client, "alice", GOOD_PW)
    client2 = app.test_client()  # extracted from walrus to support Python < 3.8
    for _ in range(5):
        login(client2, "ghost", "x", ip="10.0.6.6")
    for path in ("/dashboard", "/history", "/history?status=Failed&suspicious=1&q=ghost&date_from=2020-01-01",
                 "/history/export.csv", "/alerts?severity=high&status=open", "/suspicious-ips",
                 "/accounts", "/settings", "/api/dashboard", "/nonexistent"):
        resp = client.get(path)
        assert resp.status_code == (404 if path == "/nonexistent" else 200), path
    assert b"10.0.6.6" in client.get("/history?suspicious=1").data
    data = client.get("/api/dashboard").get_json()
    assert data["stats"]["failed"] == 5 and data["threat"]["level"] in ("elevated", "critical")


def test_xss_username_is_escaped_in_history(client, app):
    register(client, "alice")
    login(client, "alice", GOOD_PW)
    login(app.test_client(), "<script>alert(1)</script>", "x")
    html = client.get("/history").data
    assert b"<script>alert(1)</script>" not in html and b"&lt;script&gt;" in html


def test_sql_injection_attempt_is_just_data(client, app):
    register(client, "alice")
    login(client, "' OR '1'='1' --", "x")
    assert query(app, "SELECT COUNT(*) AS c FROM users")[0]["c"] == 1
    assert query(app, "SELECT status FROM login_attempts")[0]["status"] == "Failed"


def test_settings_validation_and_save(client, app):
    register(client, "admin1")
    login(client, "admin1", GOOD_PW)
    from config import DEFAULT_SETTINGS
    good = {k: v for k, v in DEFAULT_SETTINGS.items()}
    good["lockout_minutes"] = 30
    client.post("/settings", data=good)
    assert query(app, "SELECT value FROM settings WHERE key='lockout_minutes'")[0]["value"] == "30"
    bad = dict(good, lockout_minutes="-5")
    client.post("/settings", data=bad)
    assert query(app, "SELECT value FROM settings WHERE key='lockout_minutes'")[0]["value"] == "30"
