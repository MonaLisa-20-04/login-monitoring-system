"""Registration, login verification and automatic account lockout."""
import sqlite3
from collections import namedtuple
from datetime import timedelta
from math import ceil

from werkzeug.security import check_password_hash, generate_password_hash

from ..database import get_db
from ..models import User, get_settings, get_user_row_by_username
from ..utils.timeutil import parse, to_str, utcnow
from . import detection_service, monitor_service

LoginResult = namedtuple("LoginResult", "user message category")

# A throwaway hash. Checking a password against it for unknown usernames makes
# "unknown user" and "wrong password" take about the same time, so an attacker
# cannot discover valid usernames by measuring response time.
_DUMMY_HASH = generate_password_hash("not-a-real-password")

GENERIC_FAIL = "Invalid username or password."


def register_user(username, email, password):
    """Create a user. Returns (ok, message). The first user becomes admin."""
    db = get_db()
    is_first = db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
    try:
        db.execute(
            "INSERT INTO users (username, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
            (username, email, generate_password_hash(password),  # salted scrypt hash, never plain text
             "admin" if is_first else "user", to_str(utcnow())),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return False, "That username or email is already registered."
    return True, "Account created. You can sign in now."


def log_lockout_event(username, ip, event_type, details):
    get_db().execute(
        "INSERT INTO lockout_events (username, ip_address, event_type, timestamp, details) VALUES (?, ?, ?, ?, ?)",
        (username, ip, event_type, to_str(utcnow()), details),
    )


def unlock_user(user_id, details, ip=None):
    db = get_db()
    row = db.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        return False
    db.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?", (user_id,))
    log_lockout_event(row["username"], ip, "unlock", details)
    db.commit()
    return True


def attempt_login(username, password, ip):
    """Check credentials, record the attempt, apply lockout, run detection."""
    db = get_db()
    settings = get_settings()
    now = utcnow()
    row = get_user_row_by_username(username)
    logged_name = row["username"] if row else username

    if row and row["locked_until"]:
        locked_until = parse(row["locked_until"])
        if locked_until > now:
            # Locked: reject WITHOUT checking the password (the right password
            # must not work during a lock) and without extending the lock.
            attempt_id = monitor_service.record_attempt(logged_name, ip, "Failed", "Account locked")
            # Commit AFTER detection so the INSERT is visible to the detection
            # rules (consistent with the success/failure paths further below).
            detection_service.analyze_attempt(logged_name, ip, "Failed", attempt_id)
            db.commit()
            minutes = max(1, ceil((locked_until - now).total_seconds() / 60))
            return LoginResult(None, f"This account is temporarily locked. Try again in about {minutes} minute(s).", "danger")
        # Lock period over: automatic unlock
        db.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?", (row["id"],))
        log_lockout_event(row["username"], ip, "unlock", "Lockout period expired (automatic unlock).")
        db.commit()
        row = get_user_row_by_username(username)

    if row:
        password_ok = check_password_hash(row["password_hash"], password)
    else:
        # Run the hash comparison anyway so "unknown user" and "wrong password"
        # take the same wall-clock time (timing-safe enumeration protection).
        # The result is intentionally discarded — an unknown user can never succeed.
        _ = check_password_hash(_DUMMY_HASH, password)
        password_ok = False

    if password_ok:
        db.execute("UPDATE users SET failed_attempts = 0 WHERE id = ?", (row["id"],))
        attempt_id = monitor_service.record_attempt(logged_name, ip, "Success")
        db.commit()
        detection_service.analyze_attempt(logged_name, ip, "Success", attempt_id)
        return LoginResult(User(row), "Signed in successfully.", "success")

    # ---- failure path
    reason = "Invalid password" if row else "Unknown username"
    attempt_id = monitor_service.record_attempt(logged_name, ip, "Failed", reason)
    message, category = GENERIC_FAIL, "danger"

    if row:
        failures = row["failed_attempts"] + 1
        if failures >= settings["lockout_threshold"]:
            until = now + timedelta(minutes=settings["lockout_minutes"])
            db.execute("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                       (failures, to_str(until), row["id"]))
            log_lockout_event(row["username"], ip, "lock",
                              f"Locked for {settings['lockout_minutes']} min after {failures} failed attempts.")
            detection_service.create_alert(
                "Account Locked",
                f"'{row['username']}' locked for {settings['lockout_minutes']} minutes after {failures} failed logins.",
                "high", ip=ip, username=row["username"])
            message = (f"Too many failed attempts. This account is locked for "
                       f"{settings['lockout_minutes']} minutes.")
        else:
            db.execute("UPDATE users SET failed_attempts = ? WHERE id = ?", (failures, row["id"]))
    db.commit()
    detection_service.analyze_attempt(logged_name, ip, "Failed", attempt_id)
    return LoginResult(None, message, category)
