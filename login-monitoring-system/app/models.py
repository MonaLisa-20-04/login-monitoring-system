"""User model and small database helpers (users + settings)."""
from flask_login import UserMixin

from config import DEFAULT_SETTINGS
from .database import get_db
from .utils.timeutil import parse, utcnow


class User(UserMixin):
    """Wraps a `users` row so Flask-Login can use it."""

    def __init__(self, row):
        self.id = row["id"]
        self.username = row["username"]
        self.email = row["email"]
        self.role = row["role"]
        self.failed_attempts = row["failed_attempts"]
        self.locked_until = row["locked_until"]

    @property
    def is_admin(self):
        return self.role == "admin"


def get_user_by_id(user_id):
    row = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return User(row) if row else None


def get_user_row_by_username(username):
    """Case-insensitive lookup (the column uses COLLATE NOCASE)."""
    return get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def get_settings():
    """Return the policy thresholds as a dict of ints."""
    rows = get_db().execute("SELECT key, value FROM settings").fetchall()
    values = dict(DEFAULT_SETTINGS)
    for row in rows:
        if row["key"] in values:
            try:
                values[row["key"]] = int(row["value"])
            except ValueError:
                pass
    return values


def update_settings(new_values):
    db = get_db()
    for key, value in new_values.items():
        db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, str(int(value))))
    db.commit()


def is_locked(row):
    return bool(row["locked_until"]) and parse(row["locked_until"]) > utcnow()
