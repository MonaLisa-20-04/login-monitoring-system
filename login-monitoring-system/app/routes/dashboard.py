"""Dashboard page and its JSON data endpoint (polled by dashboard.js)."""
from flask import Blueprint, jsonify, render_template
from flask_login import login_required

from ..services import monitor_service as m

bp = Blueprint("dashboard", __name__)


@bp.route("/dashboard")
@login_required
def index():
    return render_template("dashboard.html")


@bp.route("/api/dashboard")
@login_required
def data():
    stats = m.get_stats()
    ok = stats["success"]
    return jsonify(
        stats=stats,
        threat=m.get_threat_level(),
        hourly=m.hourly_series(),
        status={"success": ok, "failed": stats["failed"]},
        top_ips=m.top_failed_ips(),
        recent=m.recent_attempts(10),
        alerts=m.recent_alerts(5),
    )
