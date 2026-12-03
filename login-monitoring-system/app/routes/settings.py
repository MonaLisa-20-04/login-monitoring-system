"""Configurable detection and lockout thresholds."""
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import login_required

from config import DEFAULT_SETTINGS, SETTING_META
from ..models import get_settings, update_settings
from ..utils.security import admin_required

bp = Blueprint("settings", __name__)


@bp.route("/settings")
@login_required
def index():
    return render_template("settings.html", values=get_settings(), meta=SETTING_META)


@bp.route("/settings", methods=["POST"])
@admin_required
def save():
    new_values, errors = {}, []
    for key, (label, _help, low, high) in SETTING_META.items():
        raw = request.form.get(key, "").strip()
        # isdecimal() is used instead of isdigit() because isdigit() accepts
        # Unicode superscript digits (e.g. '²') which int() would then reject.
        if not raw.isdecimal() or not low <= int(raw) <= high:
            errors.append(f"{label} must be a whole number from {low} to {high}.")
        else:
            new_values[key] = int(raw)
    if errors:
        for e in errors:
            flash(e, "danger")
    else:
        update_settings(new_values)
        flash("Settings saved. New thresholds apply immediately.", "success")
    return redirect(url_for("settings.index"))


@bp.route("/settings/reset", methods=["POST"])
@admin_required
def reset():
    update_settings(DEFAULT_SETTINGS)
    flash("Settings restored to defaults.", "success")
    return redirect(url_for("settings.index"))
