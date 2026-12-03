"""Suspicious IP overview. Informational only: this app never blocks an IP."""
from flask import Blueprint, render_template
from flask_login import login_required

from ..services import monitor_service as m

bp = Blueprint("ips", __name__)


@bp.route("/suspicious-ips")
@login_required
def index():
    return render_template("suspicious_ips.html", ips=m.suspicious_ips())
