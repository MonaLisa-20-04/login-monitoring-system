"""Recording login attempts and querying them for the UI."""
from datetime import datetime, timedelta

from ..database import get_db
from ..utils.timeutil import to_str, utcnow
from ..utils.validators import like_escape, parse_date


def record_attempt(username, ip, status, reason=None, timestamp=None, suspicious=0):
    """Insert one row in login_attempts. The caller commits."""
    cur = get_db().execute(
        "INSERT INTO login_attempts (username, ip_address, timestamp, status, failure_reason, is_suspicious) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (username, ip, timestamp or to_str(utcnow()), status, reason, suspicious),
    )
    return cur.lastrowid


# ---------------------------------------------------------------- dashboard
def get_stats():
    db = get_db()
    row = db.execute(
        "SELECT COUNT(*) AS total, "
        "COALESCE(SUM(status = 'Success'), 0) AS success, "
        "COALESCE(SUM(status = 'Failed'), 0) AS failed, "
        "COALESCE(SUM(is_suspicious), 0) AS suspicious FROM login_attempts"
    ).fetchone()
    locked = db.execute(
        "SELECT COUNT(*) FROM users WHERE locked_until IS NOT NULL AND locked_until > ?",
        (to_str(utcnow()),),
    ).fetchone()[0]
    stats = dict(row)
    stats["locked"] = locked
    return stats


def get_threat_level():
    """Summarise open alerts into Normal / Elevated / Critical."""
    rows = get_db().execute(
        "SELECT severity, COUNT(*) AS c FROM security_alerts WHERE status = 'open' GROUP BY severity"
    ).fetchall()
    counts = {r["severity"]: r["c"] for r in rows}
    if counts.get("critical"):
        n = counts["critical"]
        return {"level": "critical", "label": "Critical",
                "text": f"{n} open critical alert{'s need' if n != 1 else ' needs'} review."}
    elevated = counts.get("high", 0) + counts.get("medium", 0)
    if elevated:
        return {"level": "elevated", "label": "Elevated",
                "text": f"{elevated} open high or medium alert{'s' if elevated != 1 else ''}."}
    return {"level": "normal", "label": "Normal", "text": "No open high-severity alerts."}


def hourly_series():
    """Attempts per hour for the last 24 hours (UTC), zero-filled.

    `end` is the current hour truncated to :00:00.
    `start` is 23 hours before `end`, so the loop produces exactly 24 slots:
    start+0h, start+1h, … start+23h (== end), covering [start, end] inclusive.
    The SQL query uses `timestamp >= start` so the current (incomplete) hour
    is included; this gives a live-updating rightmost bar on the chart.
    """
    end = utcnow().replace(minute=0, second=0)
    start = end - timedelta(hours=23)
    rows = get_db().execute(
        "SELECT strftime('%Y-%m-%d %H', timestamp) AS h, status, COUNT(*) AS c "
        "FROM login_attempts WHERE timestamp >= ? GROUP BY h, status",
        (to_str(start),),
    ).fetchall()
    data = {(r["h"], r["status"]): r["c"] for r in rows}
    labels, success, failed = [], [], []
    for i in range(24):
        t = start + timedelta(hours=i)
        key = t.strftime("%Y-%m-%d %H")
        labels.append(t.strftime("%H:00"))
        success.append(data.get((key, "Success"), 0))
        failed.append(data.get((key, "Failed"), 0))
    return {"labels": labels, "success": success, "failed": failed}


def top_failed_ips(limit=5):
    rows = get_db().execute(
        "SELECT ip_address, COUNT(*) AS c FROM login_attempts WHERE status = 'Failed' "
        "GROUP BY ip_address ORDER BY c DESC LIMIT ?", (limit,)
    ).fetchall()
    return {"labels": [r["ip_address"] for r in rows], "values": [r["c"] for r in rows]}


def recent_attempts(limit=10):
    rows = get_db().execute(
        "SELECT * FROM login_attempts ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


def recent_alerts(limit=5):
    rows = get_db().execute(
        "SELECT * FROM security_alerts ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


# ------------------------------------------------------------------ history
def _history_where(filters):
    """Build a WHERE clause. Only fixed SQL text is appended; values go in params."""
    clauses, params = [], []
    q = (filters.get("q") or "").strip()[:64]
    if q:
        clauses.append("(username LIKE ? ESCAPE '\\' OR ip_address LIKE ? ESCAPE '\\')")
        pattern = f"%{like_escape(q)}%"
        params += [pattern, pattern]
    if filters.get("status") in ("Success", "Failed"):
        clauses.append("status = ?")
        params.append(filters["status"])
    if filters.get("suspicious") == "1":
        clauses.append("is_suspicious = 1")
    start = parse_date(filters.get("date_from"))
    if start:
        clauses.append("timestamp >= ?")
        params.append(start.strftime("%Y-%m-%d 00:00:00"))
    end = parse_date(filters.get("date_to"))
    if end:
        clauses.append("timestamp < ?")
        # datetime.min.time() returns time(0, 0, 0) — equivalent to midnight.
        # Adding one day gives the exclusive upper bound for the selected date,
        # e.g. date_to=2024-05-10 → timestamp < "2024-05-11 00:00:00".
        params.append((datetime.combine(end, datetime.min.time()) + timedelta(days=1)).strftime("%Y-%m-%d 00:00:00"))
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    return where, params


def get_history(filters, page=1, per_page=15):
    where, params = _history_where(filters)
    db = get_db()
    total = db.execute(f"SELECT COUNT(*) FROM login_attempts {where}", params).fetchone()[0]
    pages = max(1, -(-total // per_page))
    page = min(max(page, 1), pages)
    rows = db.execute(
        f"SELECT * FROM login_attempts {where} ORDER BY id DESC LIMIT ? OFFSET ?",
        params + [per_page, (page - 1) * per_page],
    ).fetchall()
    return rows, total, page, pages


def get_history_all(filters, limit=5000):
    where, params = _history_where(filters)
    return get_db().execute(
        f"SELECT * FROM login_attempts {where} ORDER BY id DESC LIMIT ?", params + [limit]
    ).fetchall()


# ------------------------------------------------------------------- alerts
def list_alerts(severity=None, status=None, limit=200):
    clauses, params = [], []
    if severity in ("low", "medium", "high", "critical"):
        clauses.append("severity = ?")
        params.append(severity)
    if status in ("open", "acknowledged", "resolved"):
        clauses.append("status = ?")
        params.append(status)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    return get_db().execute(
        f"SELECT * FROM security_alerts {where} ORDER BY id DESC LIMIT ?", params + [limit]
    ).fetchall()


# ------------------------------------------------------------ suspicious IPs
def suspicious_ips():
    """One row per IP that has failures or flagged attempts, with a risk level."""
    db = get_db()
    rows = db.execute(
        "SELECT ip_address, COUNT(*) AS total, "
        "COALESCE(SUM(status = 'Failed'), 0) AS failed, "
        "COUNT(DISTINCT LOWER(username)) AS usernames, "
        "COALESCE(SUM(is_suspicious), 0) AS flagged, MAX(timestamp) AS last_seen "
        "FROM login_attempts GROUP BY ip_address "
        "HAVING failed > 0 OR flagged > 0 ORDER BY flagged DESC, failed DESC"
    ).fetchall()
    alert_rows = db.execute(
        "SELECT ip_address, COUNT(*) AS c, "
        "COALESCE(SUM(severity IN ('high','critical')), 0) AS severe "
        "FROM security_alerts WHERE ip_address IS NOT NULL GROUP BY ip_address"
    ).fetchall()
    alerts = {r["ip_address"]: r for r in alert_rows}
    result = []
    for r in rows:
        a = alerts.get(r["ip_address"])
        severe = a["severe"] if a else 0
        if severe or r["flagged"] >= 5:
            risk = "high"
        elif r["flagged"] or r["failed"] >= 3:
            risk = "medium"
        else:
            risk = "low"
        item = dict(r)
        item.update(alerts=a["c"] if a else 0, risk=risk)
        result.append(item)
    return result


# ------------------------------------------------------------------ accounts
def list_users():
    return get_db().execute("SELECT * FROM users ORDER BY id").fetchall()


def recent_lockout_events(limit=15):
    return get_db().execute(
        "SELECT * FROM lockout_events ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
