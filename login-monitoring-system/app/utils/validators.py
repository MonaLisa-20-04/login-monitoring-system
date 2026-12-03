"""Input validation and sanitization.

Validation = reject input that is not in the expected format.
Sanitization = clean input we must accept (e.g. a username typed into the
login form by an attacker). Output is also escaped by Jinja2 automatically,
which stops stored cross-site scripting (XSS).
"""
import re
from datetime import datetime

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


def clean_login_username(raw):
    """Strip control characters and cap the length before logging it."""
    return CONTROL_CHARS_RE.sub("", (raw or "").strip())[:64]


def validate_registration(username, email, password, confirm):
    """Return a list of error messages (empty list = valid)."""
    errors = []
    if not USERNAME_RE.match(username):
        errors.append("Username must be 3-30 characters: letters, numbers, dot, dash or underscore.")
    if len(email) > 120 or not EMAIL_RE.match(email):
        errors.append("Enter a valid email address.")
    if len(password) < 8 or len(password) > 128:
        errors.append("Password must be 8-128 characters.")
    else:
        if not re.search(r"[a-z]", password):
            errors.append("Password needs a lowercase letter.")
        if not re.search(r"[A-Z]", password):
            errors.append("Password needs an uppercase letter.")
        if not re.search(r"\d", password):
            errors.append("Password needs a number.")
    if password != confirm:
        errors.append("Passwords do not match.")
    return errors


def parse_date(text):
    """Return a date or None for 'YYYY-MM-DD' input."""
    try:
        return datetime.strptime(text, "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return None


def like_escape(text):
    """Escape % and _ so user input is matched literally inside LIKE."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
