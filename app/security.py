"""Role-Based Access Control (RBAC) decorators and HTTP security helpers."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from functools import wraps
import logging
from typing import Any, TypeVar

from flask import abort, has_request_context, jsonify, request
from flask_login import current_user

from app.extensions import login_manager

LOGGER = logging.getLogger(__name__)
VALID_ROLES = frozenset({"admin", "manager", "staff"})

F = TypeVar("F", bound=Callable[..., Any])


def get_request_client_context() -> tuple[str | None, str | None]:
    """Return ``(ip_address, user_agent)`` for the current Flask request."""
    if not has_request_context():
        return None, None
    forwarded = request.headers.get("X-Forwarded-For")
    ip_address = forwarded.split(",")[0].strip() if forwarded else request.remote_addr
    user_agent = request.headers.get("User-Agent")
    return (
        ip_address.strip()[:45] if ip_address else None,
        user_agent.strip()[:255] if user_agent else None,
    )


def _wants_json_response() -> bool:
    """Return True when the caller explicitly prefers a JSON error response."""
    if not has_request_context():
        return False
    if request.is_json or request.path.startswith("/admin/api/") or request.path.startswith("/api/"):
        return True
    best = request.accept_mimetypes.best_match(["application/json", "text/html"])
    return (
        best == "application/json"
        and request.accept_mimetypes[best] > request.accept_mimetypes["text/html"]
    )


def role_required(*allowed_roles: str) -> Callable[[F], F]:
    """Enforce authentication and membership in one of ``allowed_roles``."""
    normalized = frozenset(role.strip().lower() for role in allowed_roles if role and role.strip())
    if not normalized or not normalized.issubset(VALID_ROLES):
        raise ValueError(
            f"Invalid allowed_roles {allowed_roles!r}; expected subset of {sorted(VALID_ROLES)}."
        )

    def decorator(view_func: F) -> F:
        @wraps(view_func)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            if not current_user.is_authenticated or not getattr(current_user, "is_active", False):
                if _wants_json_response():
                    return jsonify({"error": "Authentication required."}), 401
                return login_manager.unauthorized()

            user_role = str(getattr(current_user, "role", "")).lower()
            if user_role not in normalized:
                LOGGER.warning(
                    "Forbidden access to %s by user_id='%s' (role='%s', required=%s)",
                    request.path,
                    getattr(current_user, "user_id", "unknown"),
                    user_role,
                    sorted(normalized),
                )
                if _wants_json_response():
                    return (
                        jsonify(
                            {
                                "error": "Forbidden",
                                "message": "Administrator or elevated role privileges required.",
                            }
                        ),
                        403,
                    )
                abort(403)

            return view_func(*args, **kwargs)

        return wrapped  # type: ignore[return-value]

    return decorator


def admin_required(view_func: F) -> F:
    """Restrict a route exclusively to active ``admin`` users."""
    return role_required("admin")(view_func)


def manager_or_admin_required(view_func: F) -> F:
    """Restrict a route to active ``admin`` or ``manager`` users."""
    return role_required("admin", "manager")(view_func)


def require_actor_role(
    actor: Any,
    allowed_roles: Iterable[str],
    action_label: str,
) -> tuple[int, str, str]:
    """Validate an active actor object (or current_user) at the service layer.

    Returns ``(user_pk, user_handle, role)`` or raises ``PermissionError``.
    """
    resolved = actor
    if resolved is None and has_request_context() and current_user.is_authenticated:
        resolved = current_user

    if resolved is None or not getattr(resolved, "is_authenticated", True):
        raise PermissionError(f"Authentication required to {action_label}.")
    if not getattr(resolved, "is_active", False):
        raise PermissionError("Deactivated account cannot perform this operation.")

    role = str(getattr(resolved, "role", "")).strip().lower()
    allowed = {r.strip().lower() for r in allowed_roles}
    if role not in allowed:
        raise PermissionError(
            f"Role '{role or 'unknown'}' is not permitted to {action_label}."
        )

    return int(resolved.id), str(resolved.user_id), role
