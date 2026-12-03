"""Register, login, logout."""
from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from config import LOGIN_RATE_LIMIT, REGISTER_RATE_LIMIT
from ..extensions import limiter
from ..services.auth_service import attempt_login, register_user
from ..utils.security import get_client_ip
from ..utils.validators import clean_login_username, validate_registration

bp = Blueprint("auth", __name__)


@bp.route("/register", methods=["GET", "POST"])
@limiter.limit(REGISTER_RATE_LIMIT, methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        errors = validate_registration(username, email, password, confirm)
        if errors:
            for e in errors:
                flash(e, "danger")
            return render_template("auth/register.html", username=username, email=email), 400
        ok, message = register_user(username, email, password)
        flash(message, "success" if ok else "danger")
        if ok:
            return redirect(url_for("auth.login"))
        return render_template("auth/register.html", username=username, email=email), 400
    return render_template("auth/register.html")


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit(LOGIN_RATE_LIMIT, methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))
    if request.method == "POST":
        username = clean_login_username(request.form.get("username"))
        password = (request.form.get("password") or "")[:256]  # cap size: hashing huge input wastes CPU
        if not username or not password:
            flash("Enter your username and password.", "warning")
            return render_template("auth/login.html", username=username), 400
        result = attempt_login(username, password, get_client_ip())
        if result.user:
            session.clear()              # drop any old session data (prevents session fixation)
            login_user(result.user)
            session.permanent = True
            flash(f"Welcome back, {result.user.username}.", "success")
            return redirect(url_for("dashboard.index"))
        flash(result.message, result.category)
        return render_template("auth/login.html", username=username), 401
    return render_template("auth/login.html")


@bp.route("/logout", methods=["POST"])   # POST + CSRF token so other sites cannot log you out
@login_required
def logout():
    logout_user()
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("auth.login"))
