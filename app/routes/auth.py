"""Authentication blueprint: login, logout, password reset, and portal landing."""

from __future__ import annotations

import logging
from urllib.parse import urlsplit

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_required, login_user, logout_user

from app.db import DatabaseError
from app.services.auth_service import (
    authenticate_user,
    change_user_password,
    record_logout_event,
)

LOGGER = logging.getLogger(__name__)
auth_bp = Blueprint("auth", __name__)


def is_safe_redirect_url(target: str | None) -> bool:
    """Validate that a post-login redirect target is a relative same-origin path."""
    if not target:
        return False
    cleaned = target.strip()
    if not cleaned or "\\" in cleaned or not cleaned.startswith("/") or cleaned.startswith("//"):
        return False
    parsed = urlsplit(cleaned)
    return parsed.scheme == "" and parsed.netloc == ""


def _client_ip() -> str | None:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr


def _user_agent() -> str | None:
    return request.headers.get("User-Agent")


@auth_bp.route("/")
@login_required
def portal_home():
    """Render the authenticated user portal overview."""
    return render_template("auth/portal_home.html")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Render and process User ID & Password authentication."""
    next_target = request.args.get("next") or request.form.get("next") or ""
    safe_next = next_target if is_safe_redirect_url(next_target) else ""

    if current_user.is_authenticated:
        return redirect(safe_next or url_for("auth.portal_home"))

    if request.method == "POST":
        user_id_input = request.form.get("user_id", "")
        password_input = request.form.get("password", "")
        remember_me = request.form.get("remember_me") == "on"

        try:
            result = authenticate_user(
                user_id_input,
                password_input,
                ip_address=_client_ip(),
                user_agent=_user_agent(),
                max_attempts=int(current_app.config.get("MAX_FAILED_LOGIN_ATTEMPTS", 5)),
                lockout_minutes=int(current_app.config.get("LOGIN_LOCKOUT_MINUTES", 15)),
            )
        except DatabaseError as exc:
            LOGGER.error("Authentication failed due to database error: %s", exc)
            flash(
                "Unable to reach the database service. Verify MySQL is running and try again.",
                "error",
            )
            return (
                render_template(
                    "auth/login.html",
                    user_id_value=user_id_input.strip(),
                    next_url=safe_next,
                ),
                503,
            )

        if result.success and result.user is not None:
            login_user(result.user, remember=remember_me)
            session.permanent = True
            flash(f"Welcome back, {result.user.full_name}.", "success")
            return redirect(safe_next or url_for("auth.portal_home"))

        flash(result.error_message or "Invalid User ID or password.", "error")
        return (
            render_template(
                "auth/login.html",
                user_id_value=user_id_input.strip(),
                next_url=safe_next,
            ),
            result.status_code,
        )

    return render_template("auth/login.html", user_id_value="", next_url=safe_next)


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Sign out the authenticated user, clear session state, and log the event."""
    record_logout_event(
        current_user,
        ip_address=_client_ip(),
        user_agent=_user_agent(),
    )
    logout_user()
    session.clear()
    flash("You have been signed out securely.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/profile/change-password", methods=["GET", "POST"])
@login_required
def profile_change_password():
    """Allow an authenticated user to change their own password securely."""
    min_len = int(current_app.config.get("MIN_PASSWORD_LENGTH", 8))

    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        try:
            ok, message = change_user_password(
                current_user,
                current_password,
                new_password,
                confirm_password,
                min_length=min_len,
                ip_address=_client_ip(),
                user_agent=_user_agent(),
            )
        except DatabaseError as exc:
            LOGGER.error("Password change failed due to database error: %s", exc)
            flash("Database error while updating password. Please try again.", "error")
            return render_template("auth/change_password.html", min_length=min_len), 503

        if ok:
            flash(message, "success")
            return redirect(url_for("auth.profile_change_password"))

        flash(message, "error")
        return render_template("auth/change_password.html", min_length=min_len), 400

    return render_template("auth/change_password.html", min_length=min_len)
