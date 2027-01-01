"""Application configuration loader for Flask and security policies."""

from __future__ import annotations

from datetime import timedelta
import logging
import os
from pathlib import Path
import secrets
from typing import Any

from app.db import load_environment

LOGGER = logging.getLogger(__name__)
_PLACEHOLDER_SECRET = "replace-with-a-64-char-cryptographically-random-hex-string"


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int_env(name: str, default: int, *, minimum: int, maximum: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def build_app_config(env_path: Path | None = None) -> dict[str, Any]:
    """Build a hardened Flask configuration dictionary from environment variables."""
    load_environment(env_path)

    flask_env = (os.getenv("FLASK_ENV") or "development").strip().lower()
    secret_key = (os.getenv("SECRET_KEY") or "").strip()

    if not secret_key or secret_key == _PLACEHOLDER_SECRET:
        if flask_env == "production":
            raise RuntimeError(
                "SECRET_KEY must be set to a strong unique secret in production."
            )
        LOGGER.warning(
            "SECRET_KEY is missing or uses the .env.example placeholder; "
            "using an ephemeral random key for this process."
        )
        secret_key = secrets.token_hex(32)

    cookie_secure = _parse_bool_env("SESSION_COOKIE_SECURE", False)
    cookie_httponly = _parse_bool_env("SESSION_COOKIE_HTTPONLY", True)
    cookie_samesite = (os.getenv("SESSION_COOKIE_SAMESITE") or "Lax").strip()
    if cookie_samesite not in {"Lax", "Strict", "None"}:
        cookie_samesite = "Lax"

    session_minutes = _parse_int_env(
        "PERMANENT_SESSION_LIFETIME_MINUTES", 480, minimum=15, maximum=10080
    )

    return {
        "FLASK_ENV": flask_env,
        "DEBUG": _parse_bool_env("FLASK_DEBUG", False),
        "SECRET_KEY": secret_key,
        "HOST": (os.getenv("HOST") or "127.0.0.1").strip(),
        "PORT": _parse_int_env("PORT", 5000, minimum=1, maximum=65535),
        "SESSION_COOKIE_NAME": "smart_inventory_session",
        "SESSION_COOKIE_SECURE": cookie_secure,
        "SESSION_COOKIE_HTTPONLY": cookie_httponly,
        "SESSION_COOKIE_SAMESITE": cookie_samesite,
        "PERMANENT_SESSION_LIFETIME": timedelta(minutes=session_minutes),
        "REMEMBER_COOKIE_NAME": "smart_inventory_remember",
        "REMEMBER_COOKIE_DURATION": timedelta(days=7),
        "REMEMBER_COOKIE_SECURE": cookie_secure,
        "REMEMBER_COOKIE_HTTPONLY": True,
        "REMEMBER_COOKIE_SAMESITE": cookie_samesite,
        "WTF_CSRF_ENABLED": True,
        "WTF_CSRF_TIME_LIMIT": 3600,
        "MAX_FAILED_LOGIN_ATTEMPTS": _parse_int_env(
            "MAX_FAILED_LOGIN_ATTEMPTS", 5, minimum=3, maximum=20
        ),
        "LOGIN_LOCKOUT_MINUTES": _parse_int_env(
            "LOGIN_LOCKOUT_MINUTES", 15, minimum=1, maximum=1440
        ),
        "MIN_PASSWORD_LENGTH": _parse_int_env(
            "MIN_PASSWORD_LENGTH", 8, minimum=8, maximum=64
        ),
        "LOW_STOCK_DEFAULT_THRESHOLD": _parse_int_env(
            "LOW_STOCK_DEFAULT_THRESHOLD", 10, minimum=0, maximum=100000
        ),
        "FORECAST_DEFAULT_HORIZON_DAYS": _parse_int_env(
            "FORECAST_DEFAULT_HORIZON_DAYS", 14, minimum=1, maximum=365
        ),
        "DEADLINE_WARNING_DAYS": _parse_int_env(
            "DEADLINE_WARNING_DAYS", 3, minimum=1, maximum=90
        ),
    }
