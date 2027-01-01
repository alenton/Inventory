"""Shared Flask extension instances initialized in the application factory."""

from __future__ import annotations

from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect

csrf = CSRFProtect()
login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message = "Please sign in with your User ID and password to continue."
login_manager.login_message_category = "warning"
login_manager.session_protection = "strong"
