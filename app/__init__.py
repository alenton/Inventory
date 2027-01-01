"""Flask application factory for the Smart Inventory & Sales Dashboard."""

from __future__ import annotations

from collections.abc import Mapping
import logging
from typing import Any

from flask import Flask, render_template, request
from flask_wtf.csrf import CSRFError

from app.config import build_app_config
from app.extensions import csrf, login_manager
from app.routes.admin import admin_bp
from app.routes.auth import auth_bp
from app.services.auth_service import get_user_by_pk


def create_app(test_config: Mapping[str, Any] | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__, template_folder="templates", static_folder="static")

    cfg = build_app_config()
    app.config.from_mapping(cfg)
    if test_config:
        app.config.from_mapping(test_config)

    logging.basicConfig(
        level=logging.DEBUG if app.config.get("DEBUG") else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    csrf.init_app(app)
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_pk: str):
        try:
            numeric_id = int(user_pk)
        except (TypeError, ValueError):
            return None
        return get_user_by_pk(numeric_id)

    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if not request.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    @app.errorhandler(CSRFError)
    def handle_csrf_error(exc: CSRFError):
        return (
            render_template(
                "errors/error.html",
                status_code=400,
                title="Security Token Expired",
                message=exc.description or "CSRF validation failed. Please refresh and try again.",
            ),
            400,
        )

    @app.errorhandler(403)
    def handle_forbidden(_exc):
        return (
            render_template(
                "errors/error.html",
                status_code=403,
                title="Access Denied",
                message="You do not have sufficient permissions to perform this action.",
            ),
            403,
        )

    @app.errorhandler(404)
    def handle_not_found(_exc):
        return (
            render_template(
                "errors/error.html",
                status_code=404,
                title="Page Not Found",
                message="The requested page or resource could not be found.",
            ),
            404,
        )

    @app.errorhandler(405)
    def handle_method_not_allowed(_exc):
        return (
            render_template(
                "errors/error.html",
                status_code=405,
                title="Method Not Allowed",
                message="This endpoint does not support the HTTP method used.",
            ),
            405,
        )

    @app.errorhandler(500)
    def handle_server_error(_exc):
        return (
            render_template(
                "errors/error.html",
                status_code=500,
                title="Internal Server Error",
                message="An unexpected server error occurred. Please try again later.",
            ),
            500,
        )

    return app
