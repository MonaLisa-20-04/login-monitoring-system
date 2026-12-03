"""Suspicious-activity detection (a tiny rule-based intrusion detection system).

After every login attempt, `analyze_attempt` runs a few rules over the recent
history stored in SQLite. When a rule matches it:
  1. creates a row in `security_alerts` (once per window, to avoid alert spam), and
  2. flags the related attempts with is_suspicious = 1 so they show in the history.
"""
from datetime import timedelta

from ..database import get_db
from ..models import get_settings
from ..utils.timeutil import to_str, utcnow


def _since(seconds):
    return to_str(utcnow() - timedelta(seconds=seconds))


def create_alert(alert_type, description, severity, ip=None, username=None, dedupe_seconds=None):
    """Insert an alert. Returns False if an identical one was raised recently."""
    db = get_db()
    if dedupe_seconds:
        existing = db.execute(
            "SELECT 1 FROM security_alerts WHERE alert_type = ? "
            "AND COALESCE(ip_address, '') = ? AND COALESCE(username, '') = ? AND timestamp >= ? LIMIT 1",
            (alert_type, ip or "", username or "", _since(dedupe_seconds)),
        ).fetchone()
        if existing:
            return False
    db.execute(
        "INSERT INTO security_alerts (alert_type, description, ip_address, username, timestamp, severity, status) "
        "VALUES (?, ?, ?, ?, ?, ?, 'open')",
        (alert_type, description, ip, username, to_str(utcnow()), severity),
    )
    return True


def analyze_attempt(username, ip, status, attempt_id):
    """Run every rule that applies to this attempt, then commit."""
    settings = get_settings()
    if status == "Failed":
        _rule_ip_bruteforce(ip, settings)
        _rule_repeated_username(username, settings)
        _rule_multi_username(ip, settings)
    else:
        _rule_success_after_failures(username, ip, attempt_id, settings)
        _rule_new_ip(username, ip, attempt_id)
    get_db().commit()


# Rule 1 -------------------------------------------------------------------
def _rule_ip_bruteforce(ip, s):
    db = get_db()
    since = _since(s["ip_window_seconds"])
    n = db.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE ip_address = ? AND status = 'Failed' AND timestamp >= ?",
        (ip, since),
    ).fetchone()[0]
    if n >= s["ip_fail_threshold"]:
        create_alert(
            "Brute Force (IP)",
            f"{n} failed logins from {ip} within {s['ip_window_seconds']} seconds.",
            "high", ip=ip, dedupe_seconds=s["ip_window_seconds"],
        )
        db.execute(
            "UPDATE login_attempts SET is_suspicious = 1 "
            "WHERE ip_address = ? AND status = 'Failed' AND timestamp >= ?", (ip, since))


# Rule 2 -------------------------------------------------------------------
def _rule_repeated_username(username, s):
    db = get_db()
    since = _since(s["user_window_seconds"])
    n = db.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE username = ? COLLATE NOCASE "
        "AND status = 'Failed' AND timestamp >= ?", (username, since),
    ).fetchone()[0]
    if n >= s["user_fail_threshold"]:
        create_alert(
            "Repeated Username Attack",
            f"{n} failed logins against '{username}' within {s['user_window_seconds']} seconds.",
            "medium", username=username, dedupe_seconds=s["user_window_seconds"],
        )
        db.execute(
            "UPDATE login_attempts SET is_suspicious = 1 WHERE username = ? COLLATE NOCASE "
            "AND status = 'Failed' AND timestamp >= ?", (username, since))


# Rule 3 -------------------------------------------------------------------
def _rule_multi_username(ip, s):
    """One IP trying many usernames = credential stuffing / username guessing."""
    db = get_db()
    since = _since(s["multi_user_window_seconds"])
    n = db.execute(
        "SELECT COUNT(DISTINCT LOWER(username)) FROM login_attempts "
        "WHERE ip_address = ? AND status = 'Failed' AND timestamp >= ?", (ip, since),
    ).fetchone()[0]
    if n >= s["multi_user_threshold"]:
        create_alert(
            "Multiple Usernames from One IP",
            f"{ip} tried {n} different usernames within {s['multi_user_window_seconds']} seconds.",
            "critical", ip=ip, dedupe_seconds=s["multi_user_window_seconds"],
        )
        db.execute(
            "UPDATE login_attempts SET is_suspicious = 1 "
            "WHERE ip_address = ? AND status = 'Failed' AND timestamp >= ?", (ip, since))


# Rule 4 (unusual patterns) -------------------------------------------------
def _rule_success_after_failures(username, ip, attempt_id, s):
    """A success right after several failures may mean the password was guessed."""
    db = get_db()
    n = db.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE username = ? COLLATE NOCASE "
        "AND status = 'Failed' AND timestamp >= ?", (username, _since(s["user_window_seconds"])),
    ).fetchone()[0]
    if n >= s["success_after_fail"]:
        create_alert(
            "Success After Failures",
            f"'{username}' logged in from {ip} after {n} recent failed attempts. Possible guessed password.",
            "critical", ip=ip, username=username, dedupe_seconds=s["user_window_seconds"],
        )
        db.execute("UPDATE login_attempts SET is_suspicious = 1 WHERE id = ?", (attempt_id,))


def _rule_new_ip(username, ip, attempt_id):
    """A user who always logs in from one place suddenly appears from another."""
    db = get_db()
    other = db.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE username = ? COLLATE NOCASE AND status = 'Success' "
        "AND ip_address != ? AND id != ?", (username, ip, attempt_id)).fetchone()[0]
    same = db.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE username = ? COLLATE NOCASE AND status = 'Success' "
        "AND ip_address = ? AND id != ?", (username, ip, attempt_id)).fetchone()[0]
    if other > 0 and same == 0:
        create_alert(
            "New IP Login",
            f"'{username}' logged in from a new IP address: {ip}.",
            "low", ip=ip, username=username,
        )
        db.execute("UPDATE login_attempts SET is_suspicious = 1 WHERE id = ?", (attempt_id,))
