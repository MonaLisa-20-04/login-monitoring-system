"""Demo data generator.   Run with:  flask --app run seed-demo

Resets the monitoring tables (attempts, alerts, lockout events) and loads
realistic activity. Demo IPs come from the reserved documentation ranges
(192.0.2.x, 198.51.100.x, 203.0.113.x), so they are never real machines.
"""
import random
from datetime import timedelta

from werkzeug.security import generate_password_hash

from ..database import get_db
from ..models import update_settings
from config import DEFAULT_SETTINGS
from .timeutil import to_str, utcnow

DEMO_USERS = [
    ("admin", "admin@example.com", "Admin@12345", "admin", "192.0.2.10"),
    ("alice", "alice@example.com", "Password@123", "user", "192.0.2.21"),
    ("bob", "bob@example.com", "Password@123", "user", "192.0.2.22"),
    ("carol", "carol@example.com", "Password@123", "user", "192.0.2.23"),
    ("dave", "dave@example.com", "Password@123", "user", "192.0.2.24"),
]


def seed_demo():
    rng = random.Random(42)
    db = get_db()
    now = utcnow()
    for table in ("login_attempts", "security_alerts", "lockout_events"):
        db.execute(f"DELETE FROM {table}")
    update_settings(DEFAULT_SETTINGS)

    for username, email, pw, role, _ip in DEMO_USERS:
        db.execute("DELETE FROM users WHERE username = ?", (username,))
        db.execute(
            "INSERT INTO users (username, email, password_hash, role, created_at) VALUES (?,?,?,?,?)",
            (username, email, generate_password_hash(pw), role, to_str(now - timedelta(days=30))))

    def attempt(offset_s, user, ip, status, reason=None, flag=0):
        db.execute(
            "INSERT INTO login_attempts (username, ip_address, timestamp, status, failure_reason, is_suspicious) "
            "VALUES (?,?,?,?,?,?)", (user, ip, to_str(now - timedelta(seconds=offset_s)), status, reason, flag))

    def alert(offset_s, kind, desc, sev, status, ip=None, user=None):
        db.execute(
            "INSERT INTO security_alerts (alert_type, description, ip_address, username, timestamp, severity, status) "
            "VALUES (?,?,?,?,?,?,?)", (kind, desc, ip, user, to_str(now - timedelta(seconds=offset_s)), sev, status))

    # 1. Normal daily traffic, with the occasional mistyped password
    for username, _e, _p, _r, ip in DEMO_USERS:
        for _ in range(rng.randint(10, 16)):
            attempt(rng.randint(900, 23 * 3600), username, ip, "Success")
        for _ in range(rng.randint(0, 2)):
            attempt(rng.randint(900, 23 * 3600), username, ip, "Failed", "Invalid password")

    # 2. Slow, low-volume probing (NOT flagged: below every threshold)
    for i in range(4):
        attempt(5 * 3600 + i * 1800, "root", "198.51.100.99", "Failed", "Unknown username")

    # 3. Success after failures: carol's password was guessed (3 hours ago)
    base = 3 * 3600
    for i in range(4):
        attempt(base - i * 15, "carol", "192.0.2.77", "Failed", "Invalid password", 1)
    attempt(base - 80, "carol", "192.0.2.77", "Success", None, 1)
    alert(base - 80, "Success After Failures",
          "'carol' logged in from 192.0.2.77 after 4 recent failed attempts. Possible guessed password.",
          "critical", "acknowledged", "192.0.2.77", "carol")

    # 4. New IP login for bob (resolved)
    attempt(2 * 3600, "bob", "192.0.2.150", "Success", None, 1)
    alert(2 * 3600, "New IP Login", "'bob' logged in from a new IP address: 192.0.2.150.",
          "low", "resolved", "192.0.2.150", "bob")

    # 5. Credential stuffing: one IP, many usernames (45 minutes ago)
    base = 45 * 60
    for i, name in enumerate(["admin", "root", "test", "guest", "user", "administrator"]):
        attempt(base - i * 12, name, "198.51.100.23", "Failed",
                "Invalid password" if name == "admin" else "Unknown username", 1)
    alert(base - 36, "Multiple Usernames from One IP",
          "198.51.100.23 tried 3 different usernames within 300 seconds.",
          "critical", "open", "198.51.100.23")
    alert(base - 48, "Brute Force (IP)",
          "5 failed logins from 198.51.100.23 within 120 seconds.", "high", "open", "198.51.100.23")

    # 6. Active brute force against dave (5 minutes ago) -> account locked now
    base = 5 * 60
    for i in range(5):
        attempt(base - i * 10, "dave", "203.0.113.45", "Failed", "Invalid password", 1)
    attempt(base - 60, "dave", "203.0.113.45", "Failed", "Account locked", 1)
    lock_time = now - timedelta(seconds=base - 40)
    db.execute("UPDATE users SET failed_attempts = 5, locked_until = ? WHERE username = 'dave'",
               (to_str(lock_time + timedelta(minutes=15)),))
    db.execute("INSERT INTO lockout_events (username, ip_address, event_type, timestamp, details) VALUES (?,?,?,?,?)",
               ("dave", "203.0.113.45", "lock", to_str(lock_time), "Locked for 15 min after 5 failed attempts."))
    alert(base - 40, "Brute Force (IP)", "5 failed logins from 203.0.113.45 within 120 seconds.",
          "high", "open", "203.0.113.45")
    alert(base - 40, "Repeated Username Attack",
          "5 failed logins against 'dave' within 300 seconds.", "medium", "open", None, "dave")
    alert(base - 40, "Account Locked", "'dave' locked for 15 minutes after 5 failed logins.",
          "high", "open", "203.0.113.45", "dave")

    # 7. An old lock/unlock pair for the lockout history
    old = 20 * 3600
    for kind, off, text in (("lock", old, "Locked for 15 min after 5 failed attempts."),
                            ("unlock", old - 900, "Lockout period expired (automatic unlock).")):
        db.execute("INSERT INTO lockout_events (username, ip_address, event_type, timestamp, details) VALUES (?,?,?,?,?)",
                   ("alice", "192.0.2.55", kind, to_str(now - timedelta(seconds=off)), text))
    db.commit()
    print("Demo data loaded.")
    print("  Admin login : admin / Admin@12345")
    print("  Other users : alice, bob, carol, dave / Password@123  (dave is currently locked)")
