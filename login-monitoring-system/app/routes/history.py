"""Searchable, filterable login history (+ CSV export)."""
import csv
import io

from flask import Blueprint, Response, render_template, request
from flask_login import login_required

from ..services import monitor_service as m

bp = Blueprint("history", __name__)
FILTER_KEYS = ("q", "status", "suspicious", "date_from", "date_to")


def _filters():
    return {k: request.args.get(k, "").strip() for k in FILTER_KEYS}


def _csv_safe(value):
    """Stop spreadsheet formula injection: prefix cells starting with = + - @."""
    value = "" if value is None else str(value)
    return "'" + value if value[:1] in ("=", "+", "-", "@") else value


@bp.route("/history")
@login_required
def index():
    filters = _filters()
    page = request.args.get("page", 1, type=int)
    rows, total, page, pages = m.get_history(filters, page)
    active = {k: v for k, v in filters.items() if v}
    return render_template("history.html", rows=rows, total=total, page=page, pages=pages,
                           filters=filters, active=active)


@bp.route("/history/export.csv")
@login_required
def export():
    rows = m.get_history_all(_filters())
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "username", "ip_address", "timestamp_utc", "status", "failure_reason", "flagged"])
    for r in rows:
        writer.writerow([r["id"], _csv_safe(r["username"]), r["ip_address"], r["timestamp"], r["status"],
                         _csv_safe(r["failure_reason"]), "yes" if r["is_suspicious"] else "no"])
    # Prepend a UTF-8 BOM so Excel opens the file with the correct encoding
    # (important when usernames contain non-ASCII characters).
    csv_bytes = "\ufeff" + buf.getvalue()
    return Response(csv_bytes, mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=login_history.csv"})
