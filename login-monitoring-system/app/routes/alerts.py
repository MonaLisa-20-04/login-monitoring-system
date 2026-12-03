"""Security alerts list and status updates."""
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import login_required

from ..database import get_db
from ..services import monitor_service as m
from ..utils.security import admin_required

bp = Blueprint("alerts", __name__)


@bp.route("/alerts")
@login_required
def index():
    severity = request.args.get("severity", "")
    status = request.args.get("status", "")
    return render_template("alerts.html", alerts=m.list_alerts(severity, status),
                           severity=severity, status=status)


@bp.route("/alerts/<int:alert_id>/status", methods=["POST"])
@admin_required
def update_status(alert_id):
    new_status = request.form.get("status", "")
    if new_status not in ("open", "acknowledged", "resolved"):
        flash("Invalid status.", "danger")
    else:
        db = get_db()
        db.execute("UPDATE security_alerts SET status = ? WHERE id = ?", (new_status, alert_id))
        db.commit()
        flash(f"Alert #{alert_id} marked {new_status}.", "success")
    return redirect(url_for("alerts.index"))
