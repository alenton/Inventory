"""Authentication, password hashing, session loading, and auth audit service."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import logging
from typing import Any

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from app.db import DatabaseError, db_transaction, fetch_one

LOGGER = logging.getLogger(__name__)

# Precomputed dummy PBKDF2 hash used to prevent timing-based user enumeration.
_DUMMY_PASSWORD_HASH = generate_password_hash("dummy-timing-guard-placeholder")
_REDACTED_KEYS = frozenset(
    {
        "password",
        "password_hash",
        "current_password",
        "new_password",
        "confirm_password",
        "csrf_token",
    }
)


@dataclass
class AuthResult:
    """Outcome of a login attempt."""

    success: bool
    user: User | None = None
    error_message: str | None = None
    status_code: int = 200


class User(UserMixin):
    """Flask-Login user model backed by the MySQL ``users`` table."""

    def __init__(
        self,
        *,
        id: int,
        user_id: str,
        full_name: str,
        email: str | None,
        role: str,
        is_active: bool,
        last_login: datetime | None = None,
        created_at: datetime | None = None,
    ) -> None:
        self.id = int(id)
        self.user_id = str(user_id)
        self.full_name = str(full_name)
        self.email = email
        self.role = str(role)
        self._is_active = bool(is_active)
        self.last_login = last_login
        self.created_at = created_at

    @property
    def is_active(self) -> bool:
        """Return False for deactivated accounts so Flask-Login blocks access."""
        return self._is_active

    def get_id(self) -> str:
        """Return the immutable numeric primary key as required by Flask-Login."""
        return str(self.id)

    @property
    def is_admin(self) -> bool:
        """Return True if the account holds the ``admin`` role."""
        return self.role == "admin"

    @property
    def is_manager_or_admin(self) -> bool:
        """Return True if the account holds ``admin`` or ``manager`` role."""
        return self.role in {"admin", "manager"}

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> User:
        """Construct a ``User`` instance from a MySQL dictionary row."""
        return cls(
            id=int(row["id"]),
            user_id=str(row["user_id"]),
            full_name=str(row["full_name"]),
            email=row.get("email"),
            role=str(row["role"]),
            is_active=bool(row["is_active"]),
            last_login=row.get("last_login"),
            created_at=row.get("created_at"),
        )


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Werkzeug PBKDF2/scrypt."""
    return generate_password_hash(plain_password)


def verify_password(password_hash: str, plain_password: str) -> bool:
    """Verify a plaintext password against a stored Werkzeug hash."""
    if not password_hash or not plain_password:
        return False
    return check_password_hash(password_hash, plain_password)


def validate_password_strength(
    password: str,
    *,
    min_length: int = 8,
) -> tuple[bool, str | None]:
    """Enforce baseline password complexity rules."""
    if not password or len(password) < min_length:
        return False, f"Password must be at least {min_length} characters long."
    if password.strip() != password:
        return False, "Password must not begin or end with whitespace."
    has_letter = any(ch.isalpha() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    if not (has_letter and has_digit):
        return False, "Password must include at least one letter and one digit."
    return True, None


def sanitize_audit_payload(data: Mapping[str, Any] | None) -> str | None:
    """Serialize an audit payload to JSON after stripping credential keys."""
    if not data:
        return None
    cleaned = {
        key: ("[REDACTED]" if key.lower() in _REDACTED_KEYS else val)
        for key, val in data.items()
    }
    return json.dumps(cleaned, default=str)


def write_audit_log(
    cursor: Any,
    *,
    actor_user_id: int | None,
    actor_handle: str,
    actor_role: str | None,
    action: str,
    entity_type: str,
    entity_id: str | None,
    summary: str,
    old_values: Mapping[str, Any] | None = None,
    new_values: Mapping[str, Any] | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> None:
    """Insert an immutable audit record inside the caller's database transaction."""
    safe_handle = (actor_handle or "UNKNOWN").strip()[:64] or "UNKNOWN"
    safe_ip = (ip_address or "").strip()[:45] or None
    safe_ua = (user_agent or "").strip()[:255] or None

    cursor.execute(
        """
        INSERT INTO audit_logs (
            actor_user_id, actor_handle, actor_role, action,
            entity_type, entity_id, summary, old_values, new_values,
            ip_address, user_agent
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            actor_user_id,
            safe_handle,
            actor_role,
            action,
            entity_type[:64],
            entity_id[:64] if entity_id is not None else None,
            summary[:255],
            sanitize_audit_payload(old_values),
            sanitize_audit_payload(new_values),
            safe_ip,
            safe_ua,
        ),
    )


def get_user_by_pk(user_pk: int) -> User | None:
    """Load an active user by numeric primary key for Flask-Login session recovery."""
    try:
        row = fetch_one(
            """
            SELECT id, user_id, full_name, email, role, is_active, last_login, created_at
            FROM users
            WHERE id = %s AND is_active = 1
            LIMIT 1
            """,
            (user_pk,),
        )
    except DatabaseError as exc:
        LOGGER.error("Database error while loading user id=%s: %s", user_pk, exc)
        return None
    return User.from_row(row) if row else None


def _utc_now_naive() -> datetime:
    """Return current UTC datetime without tzinfo to match MySQL DATETIME."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def authenticate_user(
    user_id_input: str,
    plain_password: str,
    *,
    ip_address: str | None = None,
    user_agent: str | None = None,
    max_attempts: int = 5,
    lockout_minutes: int = 15,
) -> AuthResult:
    """Authenticate a user by ``user_id`` and password with lockout & audit logging."""
    handle = (user_id_input or "").strip()
    if not handle or not plain_password:
        return AuthResult(
            success=False,
            error_message="User ID and password are required.",
            status_code=400,
        )

    now_utc = _utc_now_naive()

    with db_transaction() as cursor:
        cursor.execute(
            """
            SELECT id, user_id, full_name, email, password_hash, role, is_active,
                   failed_login_attempts, locked_until, last_login, created_at
            FROM users
            WHERE user_id = %s
            LIMIT 1
            """,
            (handle,),
        )
        row = cursor.fetchone()

        if row is None:
            # Constant-time mitigation against User ID enumeration.
            check_password_hash(_DUMMY_PASSWORD_HASH, plain_password)
            write_audit_log(
                cursor,
                actor_user_id=None,
                actor_handle=handle,
                actor_role=None,
                action="LOGIN_FAILED",
                entity_type="auth",
                entity_id=handle,
                summary=f"Failed login for unknown User ID '{handle[:64]}'",
                ip_address=ip_address,
                user_agent=user_agent,
            )
            return AuthResult(
                success=False,
                error_message="Invalid User ID or password.",
                status_code=401,
            )

        if not bool(row["is_active"]):
            write_audit_log(
                cursor,
                actor_user_id=int(row["id"]),
                actor_handle=str(row["user_id"]),
                actor_role=str(row["role"]),
                action="LOGIN_FAILED",
                entity_type="auth",
                entity_id=str(row["id"]),
                summary=f"Blocked login for deactivated account '{row['user_id']}'",
                ip_address=ip_address,
                user_agent=user_agent,
            )
            return AuthResult(
                success=False,
                error_message="This account is deactivated. Contact an administrator.",
                status_code=403,
            )

        locked_until = row.get("locked_until")
        if locked_until is not None and locked_until > now_utc:
            write_audit_log(
                cursor,
                actor_user_id=int(row["id"]),
                actor_handle=str(row["user_id"]),
                actor_role=str(row["role"]),
                action="LOGIN_FAILED",
                entity_type="auth",
                entity_id=str(row["id"]),
                summary=f"Login blocked while account '{row['user_id']}' is locked",
                ip_address=ip_address,
                user_agent=user_agent,
            )
            return AuthResult(
                success=False,
                error_message="Account temporarily locked due to repeated failed attempts. Try again later.",
                status_code=429,
            )

        if not verify_password(str(row["password_hash"]), plain_password):
            attempts = int(row["failed_login_attempts"] or 0) + 1
            next_lock = (
                now_utc + timedelta(minutes=lockout_minutes)
                if attempts >= max_attempts
                else None
            )
            cursor.execute(
                """
                UPDATE users
                SET failed_login_attempts = %s,
                    locked_until = %s
                WHERE id = %s
                """,
                (attempts, next_lock, row["id"]),
            )
            write_audit_log(
                cursor,
                actor_user_id=int(row["id"]),
                actor_handle=str(row["user_id"]),
                actor_role=str(row["role"]),
                action="LOGIN_FAILED",
                entity_type="auth",
                entity_id=str(row["id"]),
                summary=f"Invalid password for '{row['user_id']}' (attempt {attempts})",
                new_values={"failed_attempts": attempts, "locked": next_lock is not None},
                ip_address=ip_address,
                user_agent=user_agent,
            )
            if next_lock is not None:
                return AuthResult(
                    success=False,
                    error_message=(
                        f"Too many failed attempts. Account locked for {lockout_minutes} minutes."
                    ),
                    status_code=429,
                )
            return AuthResult(
                success=False,
                error_message="Invalid User ID or password.",
                status_code=401,
            )

        cursor.execute(
            """
            UPDATE users
            SET failed_login_attempts = 0,
                locked_until = NULL,
                last_login = %s
            WHERE id = %s
            """,
            (now_utc, row["id"]),
        )
        row["last_login"] = now_utc
        user = User.from_row(row)
        write_audit_log(
            cursor,
            actor_user_id=user.id,
            actor_handle=user.user_id,
            actor_role=user.role,
            action="LOGIN_SUCCESS",
            entity_type="auth",
            entity_id=str(user.id),
            summary=f"User '{user.user_id}' signed in",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        return AuthResult(success=True, user=user, status_code=200)


def change_user_password(
    user: User,
    current_password: str,
    new_password: str,
    confirm_password: str,
    *,
    min_length: int = 8,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> tuple[bool, str]:
    """Verify the current password and update the authenticated user's password hash."""
    if not current_password or not new_password or not confirm_password:
        return False, "All password fields are required."
    if new_password != confirm_password:
        return False, "New password and confirmation do not match."
    if new_password == current_password:
        return False, "New password must be different from your current password."

    is_strong, msg = validate_password_strength(new_password, min_length=min_length)
    if not is_strong:
        return False, msg or "Password does not meet security requirements."

    new_hash = hash_password(new_password)

    with db_transaction() as cursor:
        cursor.execute(
            "SELECT id, password_hash, is_active FROM users WHERE id = %s LIMIT 1",
            (user.id,),
        )
        row = cursor.fetchone()
        if row is None or not bool(row["is_active"]):
            return False, "Account is unavailable or deactivated."
        if not verify_password(str(row["password_hash"]), current_password):
            return False, "Current password is incorrect."

        cursor.execute(
            "UPDATE users SET password_hash = %s WHERE id = %s",
            (new_hash, user.id),
        )
        write_audit_log(
            cursor,
            actor_user_id=user.id,
            actor_handle=user.user_id,
            actor_role=user.role,
            action="UPDATE",
            entity_type="users",
            entity_id=str(user.id),
            summary=f"User '{user.user_id}' updated their password",
            new_values={"password_changed": True},
            ip_address=ip_address,
            user_agent=user_agent,
        )

    return True, "Your password has been updated securely."


def record_logout_event(
    user: User,
    *,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> None:
    """Persist a LOGOUT audit record when a signed-in user logs out."""
    try:
        with db_transaction() as cursor:
            write_audit_log(
                cursor,
                actor_user_id=user.id,
                actor_handle=user.user_id,
                actor_role=user.role,
                action="LOGOUT",
                entity_type="auth",
                entity_id=str(user.id),
                summary=f"User '{user.user_id}' signed out",
                ip_address=ip_address,
                user_agent=user_agent,
            )
    except DatabaseError as exc:
        LOGGER.warning("Failed to record LOGOUT audit event for '%s': %s", user.user_id, exc)
