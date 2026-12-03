"""Account overview and manual unlock (admin only)."""
from flask import Blueprint, flash, redirect, render_template, url_for
from flask_login import current_user, login_required

from ..models import is_locked
from ..services import monitor_service as m
from ..services.auth_service import unlock_user
from ..utils.security import admin_required, get_client_ip

bp = Blueprint("accounts", __name__)


@bp.route("/accounts")
@login_required
def index():
    users = [{"row": u, "locked": is_locked(u)} for u in m.list_users()]
    return render_template("accounts.html", users=users, events=m.recent_lockout_events())


@bp.route("/accounts/<int:user_id>/unlock", methods=["POST"])
@admin_required
def unlock(user_id):
    if unlock_user(user_id, f"Manually unlocked by admin '{current_user.username}'.", get_client_ip()):
        flash("Account unlocked.", "success")
    else:
        flash("Account not found.", "danger")
    return redirect(url_for("accounts.index"))
