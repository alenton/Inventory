"""Administrative service layer: user governance, overrides, deletions, thresholds & suppliers."""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import re
from typing import Any

from mysql.connector import IntegrityError

from app.db import db_transaction, fetch_all, fetch_one
from app.security import VALID_ROLES
from app.services.audit_service import log_action
from app.services.auth_service import hash_password, validate_password_strength

_USER_ID_RE = re.compile(r"^[A-Za-z0-9._-]{3,64}$")
_CODE_RE = re.compile(r"^[A-Za-z0-9._-]{2,32}$")

_DEFAULT_THRESHOLDS = {
    "global_product_low_stock_threshold": ("10", "int", "Default minimum stock threshold for finished products"),
    "global_material_low_stock_threshold": ("25.000", "decimal", "Default minimum stock threshold for fabrics and raw materials"),
    "order_deadline_warning_days": ("3", "int", "Days prior to due_date to flag approaching order deadlines"),
}


def _parse_nonneg_int(raw: str | None, label: str) -> int:
    try:
        val = int((raw or "").strip())
    except ValueError as exc:
        raise ValueError(f"{label} must be a whole number.") from exc
    if val < 0:
        raise ValueError(f"{label} must be zero or greater.")
    return val


def _parse_nonneg_decimal(raw: str | None, label: str, *, scale: str = "0.001") -> Decimal:
    try:
        val = Decimal((raw or "").strip()).quantize(Decimal(scale))
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"{label} must be a valid decimal number.") from exc
    if val < Decimal("0"):
        raise ValueError(f"{label} must be zero or greater.")
    return val


def _count_other_active_admins(cursor: Any, *, exclude_pk: int) -> int:
    cursor.execute(
        "SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND is_active = 1 AND id <> %s",
        (exclude_pk,),
    )
    row = cursor.fetchone()
    return int(row["cnt"]) if row else 0


# ---------------------------------------------------------------------------
# Phase 8: Admin User Management
# ---------------------------------------------------------------------------


def list_users() -> list[dict[str, Any]]:
    """Return all user accounts without password hashes for the Admin directory."""
    now_utc = datetime.now(timezone.utc).replace(tzinfo=None)
    rows = fetch_all(
        """
        SELECT id, user_id, full_name, email, role, is_active,
               failed_login_attempts, locked_until, last_login, created_at
        FROM users
        ORDER BY FIELD(role, 'admin', 'manager', 'staff'), is_active DESC, user_id ASC
        """
    )
    for row in rows:
        locked_until = row.get("locked_until")
        row["is_locked"] = bool(locked_until is not None and locked_until > now_utc)
    return rows


def get_user_dashboard_metrics() -> dict[str, int]:
    """Compute high-level user counts for the Admin Command Center."""
    users = list_users()
    return {
        "total": len(users),
        "active": sum(1 for u in users if u["is_active"]),
        "suspended": sum(1 for u in users if not u["is_active"]),
        "admins": sum(1 for u in users if u["role"] == "admin" and u["is_active"]),
        "managers": sum(1 for u in users if u["role"] == "manager" and u["is_active"]),
        "staff": sum(1 for u in users if u["role"] == "staff" and u["is_active"]),
        "locked": sum(1 for u in users if u["is_locked"]),
    }


def create_user_account(
    *,
    user_id: str,
    full_name: str,
    email: str | None,
    role: str,
    password: str,
    confirm_password: str,
    created_by_id: int,
    min_length: int = 8,
) -> tuple[bool, str]:
    """Create a new application user account with hashed password and audit trail."""
    clean_uid = (user_id or "").strip()
    clean_name = (full_name or "").strip()
    clean_email = (email or "").strip() or None
    clean_role = (role or "").strip().lower()

    if not _USER_ID_RE.match(clean_uid):
        return False, "User ID must be 3–64 characters (letters, digits, '.', '_', '-')."
    if not clean_name:
        return False, "Full name is required."
    if clean_role not in VALID_ROLES:
        return False, "Role must be one of: admin, manager, or staff."
    if password != confirm_password:
        return False, "Password and confirmation do not match."

    strong, msg = validate_password_strength(password, min_length=min_length)
    if not strong:
        return False, msg or "Password does not meet security requirements."

    pw_hash = hash_password(password)

    try:
        with db_transaction() as cursor:
            cursor.execute(
                "SELECT id FROM users WHERE user_id = %s LIMIT 1",
                (clean_uid,),
            )
            if cursor.fetchone():
                return False, f"User ID '{clean_uid}' already exists."

            if clean_email:
                cursor.execute(
                    "SELECT id FROM users WHERE email = %s LIMIT 1",
                    (clean_email,),
                )
                if cursor.fetchone():
                    return False, f"Email '{clean_email}' is already registered."

            cursor.execute(
                """
                INSERT INTO users (
                    user_id, full_name, email, password_hash, role, is_active, created_by
                )
                VALUES (%s, %s, %s, %s, %s, 1, %s)
                """,
                (clean_uid, clean_name, clean_email, pw_hash, clean_role, created_by_id),
            )
            new_id = int(cursor.lastrowid)
            log_action(
                "CREATE",
                "users",
                new_id,
                f"Admin created {clean_role} account '{clean_uid}'",
                new_values={
                    "user_id": clean_uid,
                    "full_name": clean_name,
                    "email": clean_email,
                    "role": clean_role,
                    "is_active": 1,
                },
                cursor=cursor,
            )
        return True, f"Created account '{clean_uid}' with role '{clean_role}'."
    except IntegrityError:
        return False, "User ID or email conflicts with an existing record."


def update_user_role(*, target_pk: int, new_role: str, actor_pk: int) -> tuple[bool, str]:
    """Assign or revoke a user's RBAC role while protecting the last active admin."""
    del actor_pk
    clean_role = (new_role or "").strip().lower()
    if clean_role not in VALID_ROLES:
        return False, "Invalid role selected."

    with db_transaction() as cursor:
        cursor.execute(
            "SELECT id, user_id, role, is_active FROM users WHERE id = %s LIMIT 1",
            (target_pk,),
        )
        target = cursor.fetchone()
        if not target:
            return False, "User account not found."

        old_role = str(target["role"])
        if old_role == clean_role:
            return True, f"Account '{target['user_id']}' already holds role '{clean_role}'."

        if old_role == "admin" and clean_role != "admin" and bool(target["is_active"]):
            if _count_other_active_admins(cursor, exclude_pk=target_pk) == 0:
                return False, "Cannot revoke admin role from the last active administrator."

        cursor.execute("UPDATE users SET role = %s WHERE id = %s", (clean_role, target_pk))
        log_action(
            "UPDATE",
            "users",
            target_pk,
            f"Changed role for '{target['user_id']}' from '{old_role}' to '{clean_role}'",
            old_values={"role": old_role},
            new_values={"role": clean_role},
            cursor=cursor,
        )
    return True, f"Updated '{target['user_id']}' role to '{clean_role}'."


def toggle_user_status(*, target_pk: int, actor_pk: int) -> tuple[bool, str]:
    """Activate or suspend a user account while preventing admin self-lockout."""
    if target_pk == actor_pk:
        return False, "You cannot suspend your own active administrator session."

    with db_transaction() as cursor:
        cursor.execute(
            "SELECT id, user_id, role, is_active FROM users WHERE id = %s LIMIT 1",
            (target_pk,),
        )
        target = cursor.fetchone()
        if not target:
            return False, "User account not found."

        old_active = int(target["is_active"])
        new_active = 0 if old_active == 1 else 1

        if old_active == 1 and target["role"] == "admin":
            if _count_other_active_admins(cursor, exclude_pk=target_pk) == 0:
                return False, "Cannot suspend the last active administrator."

        cursor.execute(
            "UPDATE users SET is_active = %s WHERE id = %s",
            (new_active, target_pk),
        )
        label = "activated" if new_active == 1 else "suspended"
        log_action(
            "STATUS_CHANGE",
            "users",
            target_pk,
            f"Admin {label} account '{target['user_id']}'",
            old_values={"is_active": old_active},
            new_values={"is_active": new_active},
            cursor=cursor,
        )
    return True, f"Account '{target['user_id']}' has been {label}."


def admin_reset_user_password(
    *,
    target_pk: int,
    new_password: str,
    confirm_password: str,
    min_length: int = 8,
) -> tuple[bool, str]:
    """Reset any user's password hash and clear active login lockouts."""
    if new_password != confirm_password:
        return False, "New password and confirmation do not match."
    strong, msg = validate_password_strength(new_password, min_length=min_length)
    if not strong:
        return False, msg or "Password does not meet security requirements."

    new_hash = hash_password(new_password)

    with db_transaction() as cursor:
        cursor.execute(
            "SELECT id, user_id FROM users WHERE id = %s LIMIT 1",
            (target_pk,),
        )
        target = cursor.fetchone()
        if not target:
            return False, "User account not found."

        cursor.execute(
            """
            UPDATE users
            SET password_hash = %s,
                failed_login_attempts = 0,
                locked_until = NULL
            WHERE id = %s
            """,
            (new_hash, target_pk),
        )
        log_action(
            "OVERRIDE",
            "users",
            target_pk,
            f"Admin reset password for '{target['user_id']}'",
            new_values={"password_reset_by_admin": True, "lockout_cleared": True},
            cursor=cursor,
        )
    return True, f"Password reset and lockout cleared for '{target['user_id']}'."


def unlock_user_account(*, target_pk: int) -> tuple[bool, str]:
    """Clear failed login lockouts on a locked user account."""
    with db_transaction() as cursor:
        cursor.execute(
            "SELECT id, user_id FROM users WHERE id = %s LIMIT 1",
            (target_pk,),
        )
        target = cursor.fetchone()
        if not target:
            return False, "User account not found."

        cursor.execute(
            "UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = %s",
            (target_pk,),
        )
        log_action(
            "STATUS_CHANGE",
            "users",
            target_pk,
            f"Admin unlocked account '{target['user_id']}'",
            new_values={"failed_login_attempts": 0, "locked_until": None},
            cursor=cursor,
        )
    return True, f"Account '{target['user_id']}' unlocked."


# ---------------------------------------------------------------------------
# Phase 9: Global Low-Stock Alert Thresholds
# ---------------------------------------------------------------------------


def ensure_system_settings_table(cursor: Any) -> None:
    """Idempotently create and seed ``system_settings`` if not yet initialized."""
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS `system_settings` (
            `setting_key` VARCHAR(64) NOT NULL,
            `setting_value` VARCHAR(255) NOT NULL,
            `value_type` ENUM('int', 'decimal', 'bool', 'string') NOT NULL DEFAULT 'string',
            `description` VARCHAR(255) NULL DEFAULT NULL,
            `updated_by` BIGINT UNSIGNED NULL DEFAULT NULL,
            `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (`setting_key`),
            KEY `idx_settings_updated_by` (`updated_by`),
            CONSTRAINT `fk_settings_updated_by`
                FOREIGN KEY (`updated_by`) REFERENCES `users` (`id`)
                ON DELETE SET NULL ON UPDATE RESTRICT
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """
    )
    for key, (val, vtype, desc) in _DEFAULT_THRESHOLDS.items():
        cursor.execute(
            """
            INSERT IGNORE INTO system_settings (setting_key, setting_value, value_type, description)
            VALUES (%s, %s, %s, %s)
            """,
            (key, val, vtype, desc),
        )


def get_global_thresholds() -> dict[str, Any]:
    """Fetch current global low-stock and deadline threshold settings."""
    with db_transaction() as cursor:
        ensure_system_settings_table(cursor)
        cursor.execute("SELECT setting_key, setting_value, updated_at FROM system_settings")
        rows = cursor.fetchall()

    mapping = {row["setting_key"]: row["setting_value"] for row in rows}
    return {
        "global_product_low_stock_threshold": int(
            mapping.get("global_product_low_stock_threshold", "10")
        ),
        "global_material_low_stock_threshold": str(
            mapping.get("global_material_low_stock_threshold", "25.000")
        ),
        "order_deadline_warning_days": int(mapping.get("order_deadline_warning_days", "3")),
    }


def update_global_thresholds(
    *,
    product_threshold_raw: str | None,
    material_threshold_raw: str | None,
    deadline_days_raw: str | None,
    apply_to_existing: bool,
    actor_pk: int,
) -> tuple[bool, str]:
    """Persist global low-stock thresholds and optionally cascade to catalog items."""
    try:
        prod_thresh = _parse_nonneg_int(product_threshold_raw, "Product low-stock threshold")
        mat_thresh = _parse_nonneg_decimal(
            material_threshold_raw, "Material low-stock threshold", scale="0.001"
        )
        deadline_days = _parse_nonneg_int(deadline_days_raw, "Deadline warning days")
    except ValueError as exc:
        return False, str(exc)

    if deadline_days < 1 or deadline_days > 90:
        return False, "Deadline warning days must be between 1 and 90."

    with db_transaction() as cursor:
        ensure_system_settings_table(cursor)
        cursor.execute("SELECT setting_key, setting_value FROM system_settings")
        old_map = {row["setting_key"]: row["setting_value"] for row in cursor.fetchall()}

        updates = {
            "global_product_low_stock_threshold": str(prod_thresh),
            "global_material_low_stock_threshold": f"{mat_thresh:.3f}",
            "order_deadline_warning_days": str(deadline_days),
        }
        for key, val in updates.items():
            vtype = _DEFAULT_THRESHOLDS[key][1]
            desc = _DEFAULT_THRESHOLDS[key][2]
            cursor.execute(
                """
                INSERT INTO system_settings (setting_key, setting_value, value_type, description, updated_by)
                VALUES (%s, %s, %s, %s, %s)
                ON DUPLICATE KEY UPDATE
                    setting_value = VALUES(setting_value),
                    updated_by = VALUES(updated_by)
                """,
                (key, val, vtype, desc, actor_pk),
            )

        products_updated = 0
        materials_updated = 0
        if apply_to_existing:
            cursor.execute(
                "UPDATE products SET reorder_level = %s, updated_by = %s",
                (prod_thresh, actor_pk),
            )
            products_updated = int(cursor.rowcount)
            cursor.execute(
                "UPDATE raw_materials SET reorder_level = %s, updated_by = %s",
                (mat_thresh, actor_pk),
            )
            materials_updated = int(cursor.rowcount)

        log_action(
            "OVERRIDE",
            "system_settings",
            "global_thresholds",
            "Updated global low-stock alert and deadline thresholds",
            old_values=old_map,
            new_values={
                **updates,
                "applied_to_existing": apply_to_existing,
                "products_updated": products_updated,
                "materials_updated": materials_updated,
            },
            cursor=cursor,
        )

    suffix = (
        f" Applied to {products_updated} product(s) and {materials_updated} material(s)."
        if apply_to_existing
        else ""
    )
    return True, f"Global alert thresholds updated.{suffix}"


# ---------------------------------------------------------------------------
# Phase 9: Admin Overrides & Erroneous Record Deletions
# ---------------------------------------------------------------------------


def list_products_for_admin() -> list[dict[str, Any]]:
    """List products with linked order/sales reference counts for Admin control."""
    return fetch_all(
        """
        SELECT p.id, p.sku, p.name, p.category, p.unit_price, p.current_stock,
               p.reorder_level, p.is_active,
               (SELECT COUNT(*) FROM order_items oi WHERE oi.product_id = p.id) AS order_refs,
               (SELECT COUNT(*) FROM sales_history sh WHERE sh.product_id = p.id) AS sales_refs
        FROM products p
        ORDER BY p.is_active DESC, p.sku ASC
        """
    )


def list_raw_materials_for_admin() -> list[dict[str, Any]]:
    """List raw materials (fabrics/trims) with supplier labels for stock overrides."""
    return fetch_all(
        """
        SELECT rm.id, rm.material_code, rm.name, rm.category, rm.unit_of_measure,
               rm.current_stock, rm.reorder_level, rm.unit_cost, rm.is_active,
               s.name AS supplier_name
        FROM raw_materials rm
        LEFT JOIN suppliers s ON s.id = rm.preferred_supplier_id
        ORDER BY rm.is_active DESC, rm.material_code ASC
        """
    )


def list_orders_for_admin() -> list[dict[str, Any]]:
    """List customer orders with line counts for Admin inspection and deletion."""
    return fetch_all(
        """
        SELECT co.id, co.order_number, co.customer_name, co.order_date, co.due_date,
               co.priority, co.status, co.total_amount,
               (SELECT COUNT(*) FROM order_items oi WHERE oi.order_id = co.id) AS item_count
        FROM customer_orders co
        ORDER BY co.due_date ASC, co.id DESC
        """
    )


def force_adjust_product_stock(
    *,
    product_id: int,
    new_stock_raw: str | None,
    unit_price_raw: str | None,
    reorder_level_raw: str | None,
    reason: str,
    actor_pk: int,
) -> tuple[bool, str]:
    """Force-adjust finished product stock, price, or reorder threshold with audit reason."""
    clean_reason = (reason or "").strip()
    if len(clean_reason) < 3:
        return False, "A discrepancy reason (at least 3 characters) is required for stock overrides."

    try:
        new_stock = _parse_nonneg_int(new_stock_raw, "Product stock")
        unit_price = (
            _parse_nonneg_decimal(unit_price_raw, "Unit price", scale="0.01")
            if unit_price_raw and unit_price_raw.strip()
            else None
        )
        reorder_level = (
            _parse_nonneg_int(reorder_level_raw, "Reorder level")
            if reorder_level_raw and reorder_level_raw.strip()
            else None
        )
    except ValueError as exc:
        return False, str(exc)

    with db_transaction() as cursor:
        cursor.execute(
            """
            SELECT id, sku, name, current_stock, unit_price, reorder_level
            FROM products WHERE id = %s LIMIT 1
            """,
            (product_id,),
        )
        prod = cursor.fetchone()
        if not prod:
            return False, "Product not found."

        old_values = {
            "current_stock": int(prod["current_stock"]),
            "unit_price": str(prod["unit_price"]),
            "reorder_level": int(prod["reorder_level"]),
        }
        next_price = unit_price if unit_price is not None else prod["unit_price"]
        next_reorder = reorder_level if reorder_level is not None else int(prod["reorder_level"])

        cursor.execute(
            """
            UPDATE products
            SET current_stock = %s,
                unit_price = %s,
                reorder_level = %s,
                updated_by = %s
            WHERE id = %s
            """,
            (new_stock, next_price, next_reorder, actor_pk, product_id),
        )
        log_action(
            "OVERRIDE",
            "products",
            product_id,
            f"Admin override on product '{prod['sku']}': {clean_reason}",
            old_values=old_values,
            new_values={
                "current_stock": new_stock,
                "unit_price": str(next_price),
                "reorder_level": next_reorder,
                "reason": clean_reason,
            },
            cursor=cursor,
        )
    return True, f"Force-adjusted product '{prod['sku']}' stock to {new_stock} units."


def force_adjust_material_stock(
    *,
    material_id: int,
    new_stock_raw: str | None,
    unit_cost_raw: str | None,
    reorder_level_raw: str | None,
    reason: str,
    actor_pk: int,
) -> tuple[bool, str]:
    """Force-adjust raw material (fabric/trim) stock, cost, or threshold with audit reason."""
    clean_reason = (reason or "").strip()
    if len(clean_reason) < 3:
        return False, "A discrepancy reason (at least 3 characters) is required for stock overrides."

    try:
        new_stock = _parse_nonneg_decimal(new_stock_raw, "Material stock", scale="0.001")
        unit_cost = (
            _parse_nonneg_decimal(unit_cost_raw, "Unit cost", scale="0.01")
            if unit_cost_raw and unit_cost_raw.strip()
            else None
        )
        reorder_level = (
            _parse_nonneg_decimal(reorder_level_raw, "Reorder level", scale="0.001")
            if reorder_level_raw and reorder_level_raw.strip()
            else None
        )
    except ValueError as exc:
        return False, str(exc)

    with db_transaction() as cursor:
        cursor.execute(
            """
            SELECT id, material_code, name, unit_of_measure, current_stock, unit_cost, reorder_level
            FROM raw_materials WHERE id = %s LIMIT 1
            """,
            (material_id,),
        )
        mat = cursor.fetchone()
        if not mat:
            return False, "Raw material not found."

        old_values = {
            "current_stock": str(mat["current_stock"]),
            "unit_cost": str(mat["unit_cost"]),
            "reorder_level": str(mat["reorder_level"]),
        }
        next_cost = unit_cost if unit_cost is not None else mat["unit_cost"]
        next_reorder = reorder_level if reorder_level is not None else mat["reorder_level"]

        cursor.execute(
            """
            UPDATE raw_materials
            SET current_stock = %s,
                unit_cost = %s,
                reorder_level = %s,
                updated_by = %s
            WHERE id = %s
            """,
            (new_stock, next_cost, next_reorder, actor_pk, material_id),
        )
        log_action(
            "OVERRIDE",
            "raw_materials",
            material_id,
            f"Admin override on material '{mat['material_code']}': {clean_reason}",
            old_values=old_values,
            new_values={
                "current_stock": f"{new_stock:.3f}",
                "unit_cost": str(next_cost),
                "reorder_level": str(next_reorder),
                "reason": clean_reason,
            },
            cursor=cursor,
        )
    return (
        True,
        f"Force-adjusted '{mat['material_code']}' stock to {new_stock:.3f} {mat['unit_of_measure']}.",
    )


def toggle_product_status(*, product_id: int, actor_pk: int) -> tuple[bool, str]:
    """Activate or archive a product record."""
    with db_transaction() as cursor:
        cursor.execute(
            "SELECT id, sku, is_active FROM products WHERE id = %s LIMIT 1",
            (product_id,),
        )
        prod = cursor.fetchone()
        if not prod:
            return False, "Product not found."
        old_active = int(prod["is_active"])
        new_active = 0 if old_active == 1 else 1
        cursor.execute(
            "UPDATE products SET is_active = %s, updated_by = %s WHERE id = %s",
            (new_active, actor_pk, product_id),
        )
        state = "activated" if new_active == 1 else "archived"
        log_action(
            "STATUS_CHANGE",
            "products",
            product_id,
            f"Admin {state} product '{prod['sku']}'",
            old_values={"is_active": old_active},
            new_values={"is_active": new_active},
            cursor=cursor,
        )
    return True, f"Product '{prod['sku']}' {state}."


def delete_erroneous_product(*, product_id: int, reason: str) -> tuple[bool, str, int]:
    """Delete an erroneous product if unreferenced by orders or sales history."""
    clean_reason = (reason or "").strip() or "Admin deleted erroneous product record"

    with db_transaction() as cursor:
        cursor.execute(
            """
            SELECT id, sku, name, unit_price, current_stock
            FROM products WHERE id = %s LIMIT 1
            """,
            (product_id,),
        )
        prod = cursor.fetchone()
        if not prod:
            return False, "Product not found.", 404

        cursor.execute("SELECT COUNT(*) AS cnt FROM order_items WHERE product_id = %s", (product_id,))
        order_refs = int(cursor.fetchone()["cnt"])
        cursor.execute("SELECT COUNT(*) AS cnt FROM sales_history WHERE product_id = %s", (product_id,))
        sales_refs = int(cursor.fetchone()["cnt"])

        if order_refs > 0 or sales_refs > 0:
            return (
                False,
                f"Cannot hard-delete '{prod['sku']}': referenced by {order_refs} order item(s) "
                f"and {sales_refs} sales history record(s). Archive it instead.",
                409,
            )

        cursor.execute("DELETE FROM products WHERE id = %s", (product_id,))
        log_action(
            "DELETE",
            "products",
            product_id,
            f"Deleted erroneous product '{prod['sku']}': {clean_reason}",
            old_values={
                "sku": prod["sku"],
                "name": prod["name"],
                "unit_price": str(prod["unit_price"]),
                "current_stock": int(prod["current_stock"]),
            },
            cursor=cursor,
        )
    return True, f"Deleted product '{prod['sku']}' permanently.", 200


def delete_erroneous_order(*, order_id: int, reason: str) -> tuple[bool, str, int]:
    """Delete an erroneous customer order (cascading order_items) with audit logging."""
    clean_reason = (reason or "").strip() or "Admin deleted erroneous customer order"

    with db_transaction() as cursor:
        cursor.execute(
            """
            SELECT id, order_number, customer_name, due_date, status, total_amount
            FROM customer_orders WHERE id = %s LIMIT 1
            """,
            (order_id,),
        )
        order = cursor.fetchone()
        if not order:
            return False, "Customer order not found.", 404

        cursor.execute("SELECT COUNT(*) AS cnt FROM order_items WHERE order_id = %s", (order_id,))
        item_count = int(cursor.fetchone()["cnt"])

        cursor.execute("DELETE FROM customer_orders WHERE id = %s", (order_id,))
        log_action(
            "DELETE",
            "customer_orders",
            order_id,
            f"Deleted erroneous order '{order['order_number']}': {clean_reason}",
            old_values={
                "order_number": order["order_number"],
                "customer_name": order["customer_name"],
                "due_date": str(order["due_date"]),
                "status": order["status"],
                "total_amount": str(order["total_amount"]),
                "item_count": item_count,
            },
            cursor=cursor,
        )
    return True, f"Deleted order '{order['order_number']}' ({item_count} line item(s)).", 200


# ---------------------------------------------------------------------------
# Phase 9: Supplier Master Records Management
# ---------------------------------------------------------------------------


def list_suppliers_for_admin() -> list[dict[str, Any]]:
    """List all supplier master records with material and PO reference counts."""
    return fetch_all(
        """
        SELECT s.id, s.supplier_code, s.name, s.contact_person, s.phone,
               s.email, s.address, s.lead_time_days, s.is_active, s.notes,
               (SELECT COUNT(*) FROM raw_materials rm WHERE rm.preferred_supplier_id = s.id) AS material_refs,
               (SELECT COUNT(*) FROM purchase_orders po WHERE po.supplier_id = s.id) AS po_refs
        FROM suppliers s
        ORDER BY s.is_active DESC, s.supplier_code ASC
        """
    )


def create_supplier(
    *,
    supplier_code: str,
    name: str,
    contact_person: str | None,
    phone: str | None,
    email: str | None,
    address: str | None,
    lead_time_days_raw: str | None,
    notes: str | None,
    actor_pk: int,
) -> tuple[bool, str]:
    """Create a new supplier master record."""
    clean_code = (supplier_code or "").strip().upper()
    clean_name = (name or "").strip()
    if not _CODE_RE.match(clean_code):
        return False, "Supplier code must be 2–32 alphanumeric/._- characters."
    if not clean_name:
        return False, "Supplier name is required."

    try:
        lead_time = _parse_nonneg_int(lead_time_days_raw or "7", "Lead time days")
    except ValueError as exc:
        return False, str(exc)

    payload = {
        "supplier_code": clean_code,
        "name": clean_name,
        "contact_person": (contact_person or "").strip() or None,
        "phone": (phone or "").strip() or None,
        "email": (email or "").strip() or None,
        "address": (address or "").strip() or None,
        "lead_time_days": lead_time,
        "notes": (notes or "").strip() or None,
    }

    try:
        with db_transaction() as cursor:
            cursor.execute(
                "SELECT id FROM suppliers WHERE supplier_code = %s LIMIT 1",
                (clean_code,),
            )
            if cursor.fetchone():
                return False, f"Supplier code '{clean_code}' already exists."

            cursor.execute(
                """
                INSERT INTO suppliers (
                    supplier_code, name, contact_person, phone, email, address,
                    lead_time_days, is_active, notes, created_by, updated_by
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, 1, %s, %s, %s)
                """,
                (
                    payload["supplier_code"],
                    payload["name"],
                    payload["contact_person"],
                    payload["phone"],
                    payload["email"],
                    payload["address"],
                    payload["lead_time_days"],
                    payload["notes"],
                    actor_pk,
                    actor_pk,
                ),
            )
            new_id = int(cursor.lastrowid)
            log_action(
                "CREATE",
                "suppliers",
                new_id,
                f"Created supplier '{clean_code}' ({clean_name})",
                new_values=payload,
                cursor=cursor,
            )
        return True, f"Supplier '{clean_code}' created."
    except IntegrityError:
        return False, "Supplier code conflicts with an existing supplier."


def update_supplier(
    *,
    supplier_id: int,
    name: str,
    contact_person: str | None,
    phone: str | None,
    email: str | None,
    address: str | None,
    lead_time_days_raw: str | None,
    notes: str | None,
    actor_pk: int,
) -> tuple[bool, str]:
    """Update an existing supplier master record with before/after audit logging."""
    clean_name = (name or "").strip()
    if not clean_name:
        return False, "Supplier name is required."

    try:
        lead_time = _parse_nonneg_int(lead_time_days_raw or "7", "Lead time days")
    except ValueError as exc:
        return False, str(exc)

    with db_transaction() as cursor:
        cursor.execute(
            """
            SELECT id, supplier_code, name, contact_person, phone, email,
                   address, lead_time_days, notes
            FROM suppliers WHERE id = %s LIMIT 1
            """,
            (supplier_id,),
        )
        old = cursor.fetchone()
        if not old:
            return False, "Supplier record not found."

        new_values = {
            "name": clean_name,
            "contact_person": (contact_person or "").strip() or None,
            "phone": (phone or "").strip() or None,
            "email": (email or "").strip() or None,
            "address": (address or "").strip() or None,
            "lead_time_days": lead_time,
            "notes": (notes or "").strip() or None,
        }
        cursor.execute(
            """
            UPDATE suppliers
            SET name = %s,
                contact_person = %s,
                phone = %s,
                email = %s,
                address = %s,
                lead_time_days = %s,
                notes = %s,
                updated_by = %s
            WHERE id = %s
            """,
            (
                new_values["name"],
                new_values["contact_person"],
                new_values["phone"],
                new_values["email"],
                new_values["address"],
                new_values["lead_time_days"],
                new_values["notes"],
                actor_pk,
                supplier_id,
            ),
        )
        log_action(
            "UPDATE",
            "suppliers",
            supplier_id,
            f"Updated supplier '{old['supplier_code']}'",
            old_values={k: old.get(k) for k in new_values},
            new_values=new_values,
            cursor=cursor,
        )
    return True, f"Updated supplier '{old['supplier_code']}'."


def toggle_supplier_status(*, supplier_id: int, actor_pk: int) -> tuple[bool, str]:
    """Activate or deactivate a supplier master record."""
    with db_transaction() as cursor:
        cursor.execute(
            "SELECT id, supplier_code, is_active FROM suppliers WHERE id = %s LIMIT 1",
            (supplier_id,),
        )
        sup = cursor.fetchone()
        if not sup:
            return False, "Supplier record not found."
        old_active = int(sup["is_active"])
        new_active = 0 if old_active == 1 else 1
        cursor.execute(
            "UPDATE suppliers SET is_active = %s, updated_by = %s WHERE id = %s",
            (new_active, actor_pk, supplier_id),
        )
        state = "activated" if new_active == 1 else "deactivated"
        log_action(
            "STATUS_CHANGE",
            "suppliers",
            supplier_id,
            f"Admin {state} supplier '{sup['supplier_code']}'",
            old_values={"is_active": old_active},
            new_values={"is_active": new_active},
            cursor=cursor,
        )
    return True, f"Supplier '{sup['supplier_code']}' {state}."


def delete_supplier(*, supplier_id: int) -> tuple[bool, str, int]:
    """Delete an unreferenced supplier master record."""
    with db_transaction() as cursor:
        cursor.execute(
            "SELECT id, supplier_code, name FROM suppliers WHERE id = %s LIMIT 1",
            (supplier_id,),
        )
        sup = cursor.fetchone()
        if not sup:
            return False, "Supplier record not found.", 404

        cursor.execute(
            "SELECT COUNT(*) AS cnt FROM purchase_orders WHERE supplier_id = %s",
            (supplier_id,),
        )
        po_refs = int(cursor.fetchone()["cnt"])
        cursor.execute(
            "SELECT COUNT(*) AS cnt FROM raw_materials WHERE preferred_supplier_id = %s",
            (supplier_id,),
        )
        mat_refs = int(cursor.fetchone()["cnt"])

        if po_refs > 0 or mat_refs > 0:
            return (
                False,
                f"Cannot delete supplier '{sup['supplier_code']}': linked to {mat_refs} material(s) "
                f"and {po_refs} purchase order(s). Deactivate instead.",
                409,
            )

        cursor.execute("DELETE FROM suppliers WHERE id = %s", (supplier_id,))
        log_action(
            "DELETE",
            "suppliers",
            supplier_id,
            f"Deleted supplier '{sup['supplier_code']}' ({sup['name']})",
            old_values={"supplier_code": sup["supplier_code"], "name": sup["name"]},
            cursor=cursor,
        )
    return True, f"Deleted supplier '{sup['supplier_code']}'.", 200
