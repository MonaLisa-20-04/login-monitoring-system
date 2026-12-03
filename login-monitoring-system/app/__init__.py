"""Application factory."""
from pathlib import Path

import click
from flask import Flask, redirect, render_template, url_for
from flask_login import current_user
from flask_wtf.csrf import CSRFError

from config import INSTANCE_DIR, Config
from .database import close_db, init_db
from .extensions import csrf, limiter, login_manager
from .utils.security import add_security_headers


def create_app(config_object=Config):
    app = Flask(__name__, instance_path=str(INSTANCE_DIR))
    app.config.from_object(config_object)
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)

    csrf.init_app(app)
    limiter.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please sign in to continue."
    login_manager.login_message_category = "warning"
    login_manager.session_protection = "strong"

    from .models import get_user_by_id

    @login_manager.user_loader
    def load_user(user_id):
        return get_user_by_id(user_id)

    app.teardown_appcontext(close_db)
    app.after_request(add_security_headers)

    from .routes import accounts, alerts, auth, dashboard, history, ips, settings
    for module in (auth, dashboard, history, alerts, ips, accounts, settings):
        app.register_blueprint(module.bp)

    @app.route("/")
    def index():
        return redirect(url_for("dashboard.index" if current_user.is_authenticated else "auth.login"))

    # ---- secure error handling: friendly pages, no stack traces or internals
    def show_error(code, title, message):
        return render_template("errors/error.html", code=code, title=title, message=message), code

    @app.errorhandler(CSRFError)
    def csrf_error(e):
        return show_error(400, "Form expired", "Your form session expired. Go back, reload the page and try again.")

    @app.errorhandler(403)
    def forbidden(e):
        return show_error(403, "Not allowed", "Your account does not have permission to do this.")

    @app.errorhandler(404)
    def not_found(e):
        return show_error(404, "Page not found", "That page does not exist.")

    @app.errorhandler(429)
    def too_many(e):
        return show_error(429, "Too many requests", "You are sending requests too quickly. Wait a minute and try again.")

    @app.errorhandler(500)
    def server_error(e):
        return show_error(500, "Something went wrong", "An unexpected error occurred. It has been logged.")

    # ---- command line helpers
    @app.cli.command("seed-demo")
    def seed_demo_command():
        """Reset monitoring tables and load demo login activity."""
        from .utils.seed_data import seed_demo
        seed_demo()

    with app.app_context():
        init_db()
    return app
