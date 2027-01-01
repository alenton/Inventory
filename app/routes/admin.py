"""Admin Command Center blueprint: user management, audit trail, overrides & master data."""

from __future__ import annotations

import logging

from flask import (
    Blueprint,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import current_user, login_required

from app.db import DatabaseError
from app.security import VALID_ROLES, admin_required
from app.services.admin_service import (
    admin_reset_user_password,
    create_supplier,
    create_user_account,
    delete_erroneous_order,
    delete_erroneous_product,
    delete_supplier,
    force_adjust_material_stock,
    force_adjust_product_stock,
    get_global_thresholds,
    get_user_dashboard_metrics,
    list_orders_for_admin,
    list_products_for_admin,
    list_raw_materials_for_admin,
    list_suppliers_for_admin,
    list_users,
    toggle_product_status,
    toggle_supplier_status,
    toggle_user_status,
    unlock_user_account,
    update_global_thresholds,
    update_supplier,
    update_user_role,
)
from app.services.audit_service import (
    VALID_AUDIT_ACTIONS,
    get_distinct_audit_entities,
    query_audit_logs,
)

LOGGER = logging.getLogger(__name__)
admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


def _flash_result(ok: bool, message: str) -> None:
    flash(message, "success" if ok else "error")


@admin_bp.route("/")
@login_required
@admin_required
def index():
    """Redirect base /admin path to the Admin Command Center."""
    return redirect(url_for("admin.users_dashboard"))


# ---------------------------------------------------------------------------
# Phase 8: User Management & Live Activity Audit Trail
# ---------------------------------------------------------------------------


@admin_bp.route("/users")
@login_required
@admin_required
def users_dashboard():
    """Render the Admin User Management & recent activity overview."""
    min_len = int(current_app.config.get("MIN_PASSWORD_LENGTH", 8))
    try:
        users = list_users()
        metrics = get_user_dashboard_metrics()
        recent_logs, total_logs = query_audit_logs(limit=15, offset=0)
    except DatabaseError as exc:
        LOGGER.error("Failed loading admin users dashboard: %s", exc)
        flash("Unable to load user directory from MySQL.", "error")
        users, metrics, recent_logs, total_logs = [], {}, [], 0

    return render_template(
        "admin/users.html",
        users=users,
        metrics=metrics,
        recent_logs=recent_logs,
        total_logs=total_logs,
        roles=sorted(VALID_ROLES),
        min_length=min_len,
    )


@admin_bp.route("/users/create", methods=["POST"])
@login_required
@admin_required
def create_user():
    """Create a new user account with a Werkzeug-hashed password."""
    min_len = int(current_app.config.get("MIN_PASSWORD_LENGTH", 8))
    try:
        ok, msg = create_user_account(
            user_id=request.form.get("user_id", ""),
            full_name=request.form.get("full_name", ""),
            email=request.form.get("email"),
            role=request.form.get("role", "staff"),
            password=request.form.get("password", ""),
            confirm_password=request.form.get("confirm_password", ""),
            created_by_id=int(current_user.id),
            min_length=min_len,
        )
        _flash_result(ok, msg)
    except DatabaseError as exc:
        LOGGER.error("Admin user creation failed: %s", exc)
        flash("Database error while creating user account.", "error")
    return redirect(url_for("admin.users_dashboard"))


@admin_bp.route("/users/<int:user_pk>/role", methods=["POST"])
@login_required
@admin_required
def assign_role(user_pk: int):
    """Assign or revoke a user's role."""
    try:
        ok, msg = update_user_role(
            target_pk=user_pk,
            new_role=request.form.get("role", ""),
            actor_pk=int(current_user.id),
        )
        _flash_result(ok, msg)
    except DatabaseError as exc:
        LOGGER.error("Role update failed for user %s: %s", user_pk, exc)
        flash("Database error while updating user role.", "error")
    return redirect(url_for("admin.users_dashboard"))


@admin_bp.route("/users/<int:user_pk>/toggle-status", methods=["POST"])
@login_required
@admin_required
def toggle_status(user_pk: int):
    """Activate or suspend a user account."""
    try:
        ok, msg = toggle_user_status(target_pk=user_pk, actor_pk=int(current_user.id))
        _flash_result(ok, msg)
    except DatabaseError as exc:
        LOGGER.error("Status toggle failed for user %s: %s", user_pk, exc)
        flash("Database error while changing account status.", "error")
    return redirect(url_for("admin.users_dashboard"))


@admin_bp.route("/users/<int:user_pk>/reset-password", methods=["POST"])
@login_required
@admin_required
def reset_password(user_pk: int):
    """Admin password reset for any user account."""
    min_len = int(current_app.config.get("MIN_PASSWORD_LENGTH", 8))
    try:
        ok, msg = admin_reset_user_password(
            target_pk=user_pk,
            new_password=request.form.get("new_password", ""),
            confirm_password=request.form.get("confirm_password", ""),
            min_length=min_len,
        )
        _flash_result(ok, msg)
    except DatabaseError as exc:
        LOGGER.error("Admin password reset failed for user %s: %s", user_pk, exc)
        flash("Database error while resetting password.", "error")
    return redirect(url_for("admin.users_dashboard"))


@admin_bp.route("/users/<int:user_pk>/unlock", methods=["POST"])
@login_required
@admin_required
def unlock_user(user_pk: int):
    """Clear login brute-force lockout counters for a user."""
    try:
        ok, msg = unlock_user_account(target_pk=user_pk)
        _flash_result(ok, msg)
    except DatabaseError as exc:
        LOGGER.error("Unlock failed for user %s: %s", user_pk, exc)
        flash("Database error while unlocking user account.", "error")
    return redirect(url_for("admin.users_dashboard"))


@admin_bp.route("/audit-logs")
@login_required
@admin_required
def audit_logs_view():
    """Render the full filterable Admin audit trail viewer."""
    action = request.args.get("action", "").strip().upper()
    entity_type = request.args.get("entity_type", "").strip()
    actor_handle = request.args.get("actor_handle", "").strip()
    search = request.args.get("search", "").strip()
    page = max(1, request.args.get("page", default=1, type=int) or 1)
    per_page = 30
    offset = (page - 1) * per_page

    try:
        logs, total = query_audit_logs(
            action=action or None,
            entity_type=entity_type or None,
            actor_handle=actor_handle or None,
            search=search or None,
            limit=per_page,
            offset=offset,
        )
        entities = get_distinct_audit_entities()
    except DatabaseError as exc:
        LOGGER.error("Failed loading audit logs: %s", exc)
        flash("Unable to load audit logs from MySQL.", "error")
        logs, total, entities = [], 0, []

    total_pages = max(1, (total + per_page - 1) // per_page)
    return render_template(
        "admin/audit_logs.html",
        logs=logs,
        total=total,
        page=page,
        total_pages=total_pages,
        per_page=per_page,
        selected_action=action,
        selected_entity=entity_type,
        selected_actor=actor_handle,
        search_query=search,
        actions=sorted(VALID_AUDIT_ACTIONS),
        entities=entities,
    )


@admin_bp.route("/api/audit-logs")
@login_required
@admin_required
def audit_logs_api():
    """Return JSON audit trail entries for live polling/filtering."""
    action = request.args.get("action", "").strip().upper()
    entity_type = request.args.get("entity_type", "").strip()
    actor_handle = request.args.get("actor_handle", "").strip()
    search = request.args.get("search", "").strip()
    limit = min(100, max(1, request.args.get("limit", default=25, type=int) or 25))
    offset = max(0, request.args.get("offset", default=0, type=int) or 0)

    try:
        logs, total = query_audit_logs(
            action=action or None,
            entity_type=entity_type or None,
            actor_handle=actor_handle or None,
            search=search or None,
            limit=limit,
            offset=offset,
        )
    except DatabaseError as exc:
        LOGGER.error("Audit log API query failed: %s", exc)
        return jsonify({"error": "Database error retrieving audit logs."}), 500

    serialized = [
        {
            "id": row["id"],
            "actor_handle": row["actor_handle"],
            "actor_role": row["actor_role"],
            "action": row["action"],
            "entity_type": row["entity_type"],
            "entity_id": row["entity_id"],
            "summary": row["summary"],
            "old_values": row.get("old_values_text"),
            "new_values": row.get("new_values_text"),
            "ip_address": row["ip_address"],
            "created_at": (
                row["created_at"].strftime("%Y-%m-%d %H:%M:%S")
                if row.get("created_at")
                else None
            ),
        }
        for row in logs
    ]
    return jsonify({"logs": serialized, "total": total, "limit": limit, "offset": offset})


# ---------------------------------------------------------------------------
# Phase 9: Admin Overrides, Deletions, Thresholds & Supplier Master Records
# ---------------------------------------------------------------------------


@admin_bp.route("/controls")
@login_required
@admin_required
def controls_dashboard():
    """Render Admin stock overrides, erroneous deletions, thresholds & supplier CRUD."""
    try:
        thresholds = get_global_thresholds()
        products = list_products_for_admin()
        materials = list_raw_materials_for_admin()
        orders = list_orders_for_admin()
        suppliers = list_suppliers_for_admin()
    except DatabaseError as exc:
        LOGGER.error("Failed loading admin controls dashboard: %s", exc)
        flash("Unable to load master data controls from MySQL.", "error")
        thresholds = {
            "global_product_low_stock_threshold": 10,
            "global_material_low_stock_threshold": "25.000",
            "order_deadline_warning_days": 3,
        }
        products, materials, orders, suppliers = [], [], [], []

    return render_template(
        "admin/controls.html",
        thresholds=thresholds,
        products=products,
        materials=materials,
        orders=orders,
        suppliers=suppliers,
    )


@admin_bp.route("/settings/thresholds", methods=["POST"])
@login_required
@admin_required
def save_thresholds():
    """Update global low-stock alert thresholds and deadline warning window."""
    try:
        ok, msg = update_global_thresholds(
            product_threshold_raw=request.form.get("global_product_low_stock_threshold"),
            material_threshold_raw=request.form.get("global_material_low_stock_threshold"),
            deadline_days_raw=request.form.get("order_deadline_warning_days"),
            apply_to_existing=request.form.get("apply_to_existing") == "on",
            actor_pk=int(current_user.id),
        )
        _flash_result(ok, msg)
    except DatabaseError as exc:
        LOGGER.error("Global threshold update failed: %s", exc)
        flash("Database error while saving alert thresholds.", "error")
    return redirect(url_for("admin.controls_dashboard") + "#thresholds")


@admin_bp.route("/products/<int:product_id>/override-stock", methods=["POST"])
@login_required
@admin_required
def override_product_stock(product_id: int):
    """Force-adjust finished product stock, unit price, or reorder level."""
    try:
        ok, msg = force_adjust_product_stock(
            product_id=product_id,
            new_stock_raw=request.form.get("current_stock"),
            unit_price_raw=request.form.get("unit_price"),
            reorder_level_raw=request.form.get("reorder_level"),
            reason=request.form.get("reason", ""),
            actor_pk=int(current_user.id),
        )
        _flash_result(ok, msg)
    except DatabaseError as exc:
        LOGGER.error("Product override failed for %s: %s", product_id, exc)
        flash("Database error while applying product stock override.", "error")
    return redirect(url_for("admin.controls_dashboard") + "#product-overrides")


@admin_bp.route("/products/<int:product_id>/toggle-status", methods=["POST"])
@login_required
@admin_required
def toggle_product(product_id: int):
    """Archive or reactivate a product SKU."""
    try:
        ok, msg = toggle_product_status(product_id=product_id, actor_pk=int(current_user.id))
        _flash_result(ok, msg)
    except DatabaseError as exc:
        LOGGER.error("Product toggle failed for %s: %s", product_id, exc)
        flash("Database error while updating product status.", "error")
    return redirect(url_for("admin.controls_dashboard") + "#product-overrides")


@admin_bp.route("/products/<int:product_id>/delete", methods=["POST"])
@login_required
@admin_required
def delete_product(product_id: int):
    """Delete an erroneous product if unreferenced by orders or sales."""
    try:
        ok, msg, _status = delete_erroneous_product(
            product_id=product_id,
            reason=request.form.get("reason", ""),
        )
        _flash_result(ok, msg)
    except DatabaseError as exc:
        LOGGER.error("Product delete failed for %s: %s", product_id, exc)
        flash("Database error while deleting product.", "error")
    return redirect(url_for("admin.controls_dashboard") + "#product-overrides")


@admin_bp.route("/materials/<int:material_id>/override-stock", methods=["POST"])
@login_required
@admin_required
def override_material_stock(material_id: int):
    """Force-adjust raw material (fabric/trim) stock, cost, or reorder level."""
    try:
        ok, msg = force_adjust_material_stock(
            material_id=material_id,
            new_stock_raw=request.form.get("current_stock"),
            unit_cost_raw=request.form.get("unit_cost"),
            reorder_level_raw=request.form.get("reorder_level"),
            reason=request.form.get("reason", ""),
            actor_pk=int(current_user.id),
        )
        _flash_result(ok, msg)
    except DatabaseError as exc:
        LOGGER.error("Material override failed for %s: %s", material_id, exc)
        flash("Database error while applying material stock override.", "error")
    return redirect(url_for("admin.controls_dashboard") + "#material-overrides")


@admin_bp.route("/orders/<int:order_id>/delete", methods=["POST"])
@login_required
@admin_required
def delete_order(order_id: int):
    """Delete an erroneous customer order."""
    try:
        ok, msg, _status = delete_erroneous_order(
            order_id=order_id,
            reason=request.form.get("reason", ""),
        )
        _flash_result(ok, msg)
    except DatabaseError as exc:
        LOGGER.error("Order delete failed for %s: %s", order_id, exc)
        flash("Database error while deleting customer order.", "error")
    return redirect(url_for("admin.controls_dashboard") + "#order-deletions")


@admin_bp.route("/suppliers/create", methods=["POST"])
@login_required
@admin_required
def create_supplier_route():
    """Create a supplier master record."""
    try:
        ok, msg = create_supplier(
            supplier_code=request.form.get("supplier_code", ""),
            name=request.form.get("name", ""),
            contact_person=request.form.get("contact_person"),
            phone=request.form.get("phone"),
            email=request.form.get("email"),
            address=request.form.get("address"),
            lead_time_days_raw=request.form.get("lead_time_days"),
            notes=request.form.get("notes"),
            actor_pk=int(current_user.id),
        )
        _flash_result(ok, msg)
    except DatabaseError as exc:
        LOGGER.error("Supplier creation failed: %s", exc)
        flash("Database error while creating supplier.", "error")
    return redirect(url_for("admin.controls_dashboard") + "#suppliers")


@admin_bp.route("/suppliers/<int:supplier_id>/update", methods=["POST"])
@login_required
@admin_required
def update_supplier_route(supplier_id: int):
    """Update a supplier master record."""
    try:
        ok, msg = update_supplier(
            supplier_id=supplier_id,
            name=request.form.get("name", ""),
            contact_person=request.form.get("contact_person"),
            phone=request.form.get("phone"),
            email=request.form.get("email"),
            address=request.form.get("address"),
            lead_time_days_raw=request.form.get("lead_time_days"),
            notes=request.form.get("notes"),
            actor_pk=int(current_user.id),
        )
        _flash_result(ok, msg)
    except DatabaseError as exc:
        LOGGER.error("Supplier update failed for %s: %s", supplier_id, exc)
        flash("Database error while updating supplier.", "error")
    return redirect(url_for("admin.controls_dashboard") + "#suppliers")


@admin_bp.route("/suppliers/<int:supplier_id>/toggle-status", methods=["POST"])
@login_required
@admin_required
def toggle_supplier_route(supplier_id: int):
    """Activate or deactivate a supplier master record."""
    try:
        ok, msg = toggle_supplier_status(supplier_id=supplier_id, actor_pk=int(current_user.id))
        _flash_result(ok, msg)
    except DatabaseError as exc:
        LOGGER.error("Supplier toggle failed for %s: %s", supplier_id, exc)
        flash("Database error while toggling supplier status.", "error")
    return redirect(url_for("admin.controls_dashboard") + "#suppliers")


@admin_bp.route("/suppliers/<int:supplier_id>/delete", methods=["POST"])
@login_required
@admin_required
def delete_supplier_route(supplier_id: int):
    """Delete an unreferenced supplier master record."""
    try:
        ok, msg, _status = delete_supplier(supplier_id=supplier_id)
        _flash_result(ok, msg)
    except DatabaseError as exc:
        LOGGER.error("Supplier delete failed for %s: %s", supplier_id, exc)
        flash("Database error while deleting supplier.", "error")
    return redirect(url_for("admin.controls_dashboard") + "#suppliers")
