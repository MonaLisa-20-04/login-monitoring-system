"""SQLite connection handling and schema creation.

Every query in this project uses `?` placeholders (parameterized queries).
User input is never pasted into SQL text, which is what prevents SQL injection.
"""
import sqlite3

from flask import current_app, g

from config import DEFAULT_SETTINGS

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email           TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT 'user',
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    TEXT,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS login_attempts (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    username       TEXT NOT NULL,
    ip_address     TEXT NOT NULL,
    timestamp      TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('Success', 'Failed')),
    failure_reason TEXT,
    is_suspicious  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_attempts_ts   ON login_attempts (timestamp);
CREATE INDEX IF NOT EXISTS idx_attempts_ip   ON login_attempts (ip_address, timestamp);
CREATE INDEX IF NOT EXISTS idx_attempts_user ON login_attempts (username, timestamp);

CREATE TABLE IF NOT EXISTS security_alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_type  TEXT NOT NULL,
    description TEXT NOT NULL,
    ip_address  TEXT,
    username    TEXT,
    timestamp   TEXT NOT NULL,
    severity    TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved'))
);

CREATE TABLE IF NOT EXISTS lockout_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT NOT NULL,
    ip_address TEXT,
    event_type TEXT NOT NULL CHECK (event_type IN ('lock', 'unlock')),
    timestamp  TEXT NOT NULL,
    details    TEXT
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def get_db():
    """One connection per request, stored on Flask's `g` object."""
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Create tables and insert default settings (existing values are kept)."""
    db = get_db()
    db.executescript(SCHEMA)
    for key, value in DEFAULT_SETTINGS.items():
        db.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (key, str(value)))
    db.commit()
