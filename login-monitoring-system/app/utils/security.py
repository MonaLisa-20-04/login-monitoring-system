"""Security helpers: client IP, response headers, admin-only decorator."""
from functools import wraps

from flask import abort, request
from flask_login import current_user, login_required


def get_client_ip():
    """IP of the TCP connection, as seen by the server.

    We deliberately ignore headers such as X-Forwarded-For: any client can
    send those and fake its address. (If you deploy behind a trusted reverse
    proxy, configure werkzeug's ProxyFix instead.)
    """
    return request.remote_addr or "unknown"


def add_security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; frame-ancestors 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store" if request.endpoint != "static" else "public, max-age=3600"
    return response


def admin_required(view):
    """Decorator that requires the user to be logged in AND have the admin role.

    Composes Flask-Login's @login_required so that session_protection = "strong"
    re-validation runs on admin routes just as it does on ordinary protected routes.
    Unauthenticated visitors are redirected to the login page (with a `next` URL);
    authenticated non-admins receive a 403.
    """
    @wraps(view)
    @login_required          # handles unauthenticated access + session-fixation detection
    def wrapper(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return view(*args, **kwargs)
    return wrapper
