"""Application configuration and default security thresholds."""
import os
import secrets
from datetime import timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"

# Rate limits are a second defence layer (see README): they slow down
# automated guessing before the application logic even runs.
LOGIN_RATE_LIMIT = "20 per minute"
REGISTER_RATE_LIMIT = "5 per minute"

# Default detection / lockout policy. These are copied into the `settings`
# table on first run and can then be edited from the Settings page.
DEFAULT_SETTINGS = {
    "ip_fail_threshold": 5,        # failed logins from one IP ...
    "ip_window_seconds": 120,      # ... within this many seconds -> alert
    "user_fail_threshold": 5,      # failed logins against one username ...
    "user_window_seconds": 300,    # ... within this many seconds -> alert
    "multi_user_threshold": 3,     # distinct usernames tried from one IP ...
    "multi_user_window_seconds": 300,  # ... within this many seconds -> alert
    "success_after_fail": 3,       # successful login after N recent failures -> alert
    "lockout_threshold": 5,        # consecutive failures before account lock
    "lockout_minutes": 15,         # how long the lock lasts
}

# key: (label, help text, min, max)
SETTING_META = {
    "ip_fail_threshold": ("Failed attempts per IP", "Failed logins from one IP address that raise a brute-force alert.", 2, 100),
    "ip_window_seconds": ("IP detection window (seconds)", "Time window used for the per-IP rule.", 10, 3600),
    "user_fail_threshold": ("Failed attempts per username", "Failed logins against one username that raise an alert.", 2, 100),
    "user_window_seconds": ("Username detection window (seconds)", "Time window used for the per-username rule.", 10, 3600),
    "multi_user_threshold": ("Distinct usernames per IP", "Different usernames tried from one IP that raise a credential-stuffing alert.", 2, 50),
    "multi_user_window_seconds": ("Multi-username window (seconds)", "Time window used for the multi-username rule.", 10, 3600),
    "success_after_fail": ("Failures before a suspicious success", "A successful login after this many recent failures raises an alert.", 2, 50),
    "lockout_threshold": ("Account lockout threshold", "Consecutive failed logins before the account is locked.", 2, 50),
    "lockout_minutes": ("Lockout duration (minutes)", "How long a locked account stays locked before auto-unlock.", 1, 1440),
}


def load_secret_key():
    """Use SECRET_KEY from the environment, else create one and keep it on disk."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    INSTANCE_DIR.mkdir(exist_ok=True)
    key_file = INSTANCE_DIR / "secret.key"
    if key_file.exists():
        return key_file.read_text().strip()
    key = secrets.token_hex(32)
    key_file.write_text(key)
    return key


class Config:
    SECRET_KEY = load_secret_key()
    DATABASE = str(INSTANCE_DIR / "monitor.db")

    # Secure session cookies
    SESSION_COOKIE_HTTPONLY = True          # JavaScript cannot read the cookie
    SESSION_COOKIE_SAMESITE = "Lax"         # blocks most cross-site request forgery
    SESSION_COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "0") == "1"  # set to 1 behind HTTPS
    PERMANENT_SESSION_LIFETIME = timedelta(hours=1)

    # In-memory storage is per-process: it does NOT work correctly with multiple
    # Gunicorn/uWSGI workers.  Set RATELIMIT_STORAGE_URI in the environment to a
    # Redis or Memcached URL (e.g. "redis://localhost:6379/0") for production.
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_ENABLED = True
    MAX_CONTENT_LENGTH = 16 * 1024          # reject huge request bodies


class TestConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = False
    RATELIMIT_ENABLED = False
