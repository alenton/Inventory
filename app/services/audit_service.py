"""Centralized audit trail service (`log_action` and Admin log queries)."""

from __future__ import annotations

from collections.abc import Mapping
import json
import logging
from typing import Any

from flask import has_request_context
from flask_login import current_user

from app.db import DatabaseError, db_transaction, fetch_all, fetch_one
from app.security import get_request_client_context

LOGGER = logging.getLogger(__name__)

VALID_AUDIT_ACTIONS = frozenset(
    {
        "CREATE",
        "UPDATE",
        "DELETE",
        "OVERRIDE",
        "STATUS_CHANGE",
        "EXPORT",
        "LOGIN_SUCCESS",
        "LOGIN_FAILED",
        "LOGOUT",
    }
)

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


def sanitize_audit_payload(data: Mapping[str, Any] | None) -> str | None:
    """Serialize an audit payload to JSON while redacting sensitive credential keys."""
    if not data:
        return None
    cleaned = {
        key: ("[REDACTED]" if str(key).lower() in _REDACTED_KEYS else val)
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
    """Insert an immutable audit record inside an existing database cursor/transaction."""
    normalized_action = action.strip().upper()
    if normalized_action not in VALID_AUDIT_ACTIONS:
        raise ValueError(f"Unsupported audit action: {action!r}")

    safe_handle = (actor_handle or "UNKNOWN").strip()[:64] or "UNKNOWN"
    safe_entity = (entity_type or "unknown").strip()[:64] or "unknown"
    safe_summary = (summary or f"{normalized_action} on {safe_entity}").strip()[:255]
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
            normalized_action,
            safe_entity,
            str(entity_id)[:64] if entity_id is not None else None,
            safe_summary,
            sanitize_audit_payload(old_values),
            sanitize_audit_payload(new_values),
            safe_ip,
            safe_ua,
        ),
    )


def _resolve_actor(actor: Any = None) -> tuple[int | None, str, str | None]:
    """Resolve ``(actor_user_id, actor_handle, actor_role)`` from explicit actor or session."""
    candidate = actor
    if candidate is None and has_request_context() and current_user.is_authenticated:
        candidate = current_user

    if candidate is not None and getattr(candidate, "is_authenticated", True):
        uid = getattr(candidate, "id", None)
        handle = getattr(candidate, "user_id", None)
        role = getattr(candidate, "role", None)
        if handle:
            return (int(uid) if uid is not None else None, str(handle), str(role) if role else None)

    return None, "SYSTEM", "system"


def log_action(
    action: str,
    entity_type: str,
    entity_id: Any = None,
    summary: str = "",
    *,
    old_values: Mapping[str, Any] | None = None,
    new_values: Mapping[str, Any] | None = None,
    actor: Any = None,
    cursor: Any = None,
    raise_on_error: bool = True,
) -> bool:
    """Automatically record a user or system action into ``audit_logs``.

    When ``cursor`` is supplied, the audit row is inserted atomically within the
    caller's open transaction. Otherwise, a dedicated transaction is opened.
    """
    actor_user_id, actor_handle, actor_role = _resolve_actor(actor)
    ip_address, user_agent = get_request_client_context()
    entity_id_str = str(entity_id) if entity_id is not None else None

    try:
        if cursor is not None:
            write_audit_log(
                cursor,
                actor_user_id=actor_user_id,
                actor_handle=actor_handle,
                actor_role=actor_role,
                action=action,
                entity_type=entity_type,
                entity_id=entity_id_str,
                summary=summary,
                old_values=old_values,
                new_values=new_values,
                ip_address=ip_address,
                user_agent=user_agent,
            )
            return True

        with db_transaction() as txn_cursor:
            write_audit_log(
                txn_cursor,
                actor_user_id=actor_user_id,
                actor_handle=actor_handle,
                actor_role=actor_role,
                action=action,
                entity_type=entity_type,
                entity_id=entity_id_str,
                summary=summary,
                old_values=old_values,
                new_values=new_values,
                ip_address=ip_address,
                user_agent=user_agent,
            )
        return True
    except DatabaseError as exc:
        if raise_on_error:
            raise
        LOGGER.warning("Audit log write skipped due to database error: %s", exc)
        return False


def _format_json_field(raw: Any) -> str | None:
    """Normalize a MySQL JSON column value into compact readable text."""
    if raw is None:
        return None
    if isinstance(raw, (dict, list)):
        return json.dumps(raw, separators=(", ", ": "), default=str)
    try:
        parsed = json.loads(str(raw))
        return json.dumps(parsed, separators=(", ", ": "), default=str)
    except (TypeError, ValueError):
        return str(raw)


def query_audit_logs(
    *,
    action: str | None = None,
    entity_type: str | None = None,
    actor_handle: str | None = None,
    search: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[dict[str, Any]], int]:
    """Fetch paginated, filtered audit trail rows and total matching count."""
    conditions: list[str] = []
    params: list[Any] = []

    if action and action.strip().upper() in VALID_AUDIT_ACTIONS:
        conditions.append("action = %s")
        params.append(action.strip().upper())

    if entity_type and entity_type.strip():
        conditions.append("entity_type = %s")
        params.append(entity_type.strip())

    if actor_handle and actor_handle.strip():
        conditions.append("actor_handle = %s")
        params.append(actor_handle.strip())

    if search and search.strip():
        term = f"%{search.strip()}%"
        conditions.append("(summary LIKE %s OR actor_handle LIKE %s OR entity_id LIKE %s)")
        params.extend([term, term, term])

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    safe_limit = max(1, min(200, int(limit)))
    safe_offset = max(0, int(offset))

    count_row = fetch_one(
        f"SELECT COUNT(*) AS total FROM audit_logs {where_clause}",
        tuple(params),
    )
    total = int(count_row["total"]) if count_row else 0

    rows = fetch_all(
        f"""
        SELECT id, actor_user_id, actor_handle, actor_role, action,
               entity_type, entity_id, summary, old_values, new_values,
               ip_address, created_at
        FROM audit_logs
        {where_clause}
        ORDER BY created_at DESC, id DESC
        LIMIT %s OFFSET %s
        """,
        tuple(params) + (safe_limit, safe_offset),
    )

    for row in rows:
        row["old_values_text"] = _format_json_field(row.get("old_values"))
        row["new_values_text"] = _format_json_field(row.get("new_values"))

    return rows, total


def get_distinct_audit_entities() -> list[str]:
    """Return distinct entity_type labels present in ``audit_logs`` for filters."""
    rows = fetch_all(
        "SELECT DISTINCT entity_type FROM audit_logs ORDER BY entity_type ASC"
    )
    return [str(row["entity_type"]) for row in rows if row.get("entity_type")]
