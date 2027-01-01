"""Automated low-stock alert engine and supplier restock / delivery service."""

from __future__ import annotations

from datetime import date, timedelta
from decimal import Decimal
import secrets
from typing import Any

from mysql.connector import IntegrityError

from app.db import db_transaction, fetch_all, fetch_one
from app.security import require_actor_role
from app.services.audit_service import log_action
from app.services.validators import (
    parse_iso_date,
    parse_nonneg_decimal,
    parse_positive_decimal,
)

ROLES_ALL_STAFF = frozenset({"admin", "manager", "staff"})
ROLES_MANAGER_ADMIN = frozenset({"admin", "manager"})
VALID_PO_STATUSES = frozenset(
    {"draft", "ordered", "partially_received", "received", "cancelled"}
)


def _classify_material_severity(current_stock: Decimal, reorder_level: Decimal) -> str:
    if current_stock <= Decimal("0") or (
        reorder_level > Decimal("0") and current_stock <= (reorder_level * Decimal("0.5"))
    ):
        return "critical"
    return "warning"


def _classify_product_severity(current_stock: int, reorder_level: int) -> str:
    if current_stock <= 0 or (reorder_level > 0 and current_stock <= (reorder_level * 0.5)):
        return "critical"
    return "warning"


def get_low_stock_alerts(*, actor: Any = None) -> dict[str, Any]:
    """Flag all active raw materials and products at or below reorder thresholds."""
    if actor is not None:
        require_actor_role(actor, ROLES_ALL_STAFF, "view low-stock alerts")

    material_rows = fetch_all(
        """
        SELECT rm.id, rm.material_code, rm.name, rm.category, rm.unit_of_measure,
               rm.current_stock, rm.reorder_level, rm.unit_cost,
               rm.preferred_supplier_id, rm.storage_location,
               s.supplier_code, s.name AS supplier_name, s.lead_time_days,
               COALESCE(open_po.inbound_qty, 0) AS inbound_po_qty
        FROM raw_materials rm
        LEFT JOIN suppliers s ON s.id = rm.preferred_supplier_id
        LEFT JOIN (
            SELECT raw_material_id,
                   SUM(quantity_ordered - quantity_received) AS inbound_qty
            FROM purchase_orders
            WHERE status IN ('ordered', 'partially_received')
            GROUP BY raw_material_id
        ) open_po ON open_po.raw_material_id = rm.id
        WHERE rm.is_active = 1 AND rm.current_stock <= rm.reorder_level
        ORDER BY (rm.current_stock <= 0) DESC,
                 (rm.reorder_level - rm.current_stock) DESC,
                 rm.material_code ASC
        """
    )

    product_rows = fetch_all(
        """
        SELECT p.id, p.sku, p.name, p.category, p.size_variant, p.color_variant,
               p.current_stock, p.reorder_level, p.lead_time_days, p.unit_price
        FROM products p
        WHERE p.is_active = 1 AND p.current_stock <= p.reorder_level
        ORDER BY (p.current_stock <= 0) DESC,
                 (p.reorder_level - p.current_stock) DESC,
                 p.sku ASC
        """
    )

    critical_count = 0
    warning_count = 0

    for mat in material_rows:
        stock_dec = Decimal(str(mat["current_stock"]))
        reorder_dec = Decimal(str(mat["reorder_level"]))
        inbound_dec = Decimal(str(mat.get("inbound_po_qty") or "0"))
        severity = _classify_material_severity(stock_dec, reorder_dec)
        mat["severity"] = severity
        mat["deficit_qty"] = max(Decimal("0.000"), (reorder_dec - stock_dec).quantize(Decimal("0.001")))
        target_stock = reorder_dec * Decimal("2")
        mat["suggested_reorder_qty"] = max(
            Decimal("0.000"),
            (target_stock - stock_dec - inbound_dec).quantize(Decimal("0.001")),
        )
        if severity == "critical":
            critical_count += 1
        else:
            warning_count += 1

    for prod in product_rows:
        stock_int = int(prod["current_stock"])
        reorder_int = int(prod["reorder_level"])
        severity = _classify_product_severity(stock_int, reorder_int)
        prod["severity"] = severity
        prod["deficit_qty"] = max(0, reorder_int - stock_int)
        prod["suggested_production_qty"] = max(0, (reorder_int * 2) - stock_int)
        if severity == "critical":
            critical_count += 1
        else:
            warning_count += 1

    return {
        "materials": material_rows,
        "products": product_rows,
        "critical_count": critical_count,
        "warning_count": warning_count,
        "total_alerts": len(material_rows) + len(product_rows),
    }


def list_purchase_orders(
    *,
    status: str | None = None,
    include_closed: bool = True,
    actor: Any = None,
) -> list[dict[str, Any]]:
    """Return supplier purchase orders with remaining quantities and overdue indicators."""
    if actor is not None:
        require_actor_role(actor, ROLES_ALL_STAFF, "view purchase orders")

    conditions: list[str] = []
    params: list[Any] = []
    if status and status.strip():
        conditions.append("po.status = %s")
        params.append(status.strip().lower())
    elif not include_closed:
        conditions.append("po.status IN ('draft', 'ordered', 'partially_received')")

    where_sql = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    rows = fetch_all(
        f"""
        SELECT po.id, po.po_number, po.supplier_id, po.raw_material_id,
               po.quantity_ordered, po.quantity_received,
               (po.quantity_ordered - po.quantity_received) AS remaining_qty,
               po.unit_cost, po.total_cost, po.order_date, po.expected_delivery_date,
               po.received_date, po.status, po.notes,
               s.supplier_code, s.name AS supplier_name,
               rm.material_code, rm.name AS material_name, rm.unit_of_measure
        FROM purchase_orders po
        INNER JOIN suppliers s ON s.id = po.supplier_id
        INNER JOIN raw_materials rm ON rm.id = po.raw_material_id
        {where_sql}
        ORDER BY FIELD(po.status, 'ordered', 'partially_received', 'draft', 'received', 'cancelled'),
                 po.expected_delivery_date ASC,
                 po.id DESC
        """,
        tuple(params),
    )

    today = date.today()
    for row in rows:
        row["is_overdue"] = bool(
            row["status"] in {"ordered", "partially_received"}
            and row["expected_delivery_date"] < today
        )
    return rows


def get_purchase_order(po_id: int) -> dict[str, Any] | None:
    """Fetch a single purchase order by primary key."""
    return fetch_one(
        """
        SELECT po.id, po.po_number, po.supplier_id, po.raw_material_id,
               po.quantity_ordered, po.quantity_received,
               (po.quantity_ordered - po.quantity_received) AS remaining_qty,
               po.unit_cost, po.total_cost, po.order_date, po.expected_delivery_date,
               po.received_date, po.status, po.notes,
               s.supplier_code, s.name AS supplier_name,
               rm.material_code, rm.name AS material_name, rm.unit_of_measure,
               rm.current_stock AS material_current_stock
        FROM purchase_orders po
        INNER JOIN suppliers s ON s.id = po.supplier_id
        INNER JOIN raw_materials rm ON rm.id = po.raw_material_id
        WHERE po.id = %s
        LIMIT 1
        """,
        (po_id,),
    )


def _generate_po_number(prefix: str, ref_date: date) -> str:
    return f"{prefix}-{ref_date.strftime('%Y%m%d')}-{secrets.token_hex(2).upper()}"


def create_purchase_order(
    *,
    supplier_id: int,
    raw_material_id: int,
    quantity_ordered: Any,
    unit_cost: Any = None,
    order_date: Any = None,
    expected_delivery_date: Any = None,
    po_number: str | None = None,
    notes: str | None = None,
    actor: Any = None,
) -> dict[str, Any]:
    """Create a new inbound supplier purchase order (``admin`` or ``manager``)."""
    actor_pk, _, _ = require_actor_role(actor, ROLES_MANAGER_ADMIN, "create purchase order")

    qty_dec = parse_positive_decimal(quantity_ordered, "Quantity ordered", scale="0.001")
    parsed_order_date = parse_iso_date(order_date or date.today(), "Order date")
    clean_po_no = (po_number or "").strip().upper() or _generate_po_number("PO", parsed_order_date)

    try:
        with db_transaction() as cursor:
            cursor.execute(
                "SELECT id FROM purchase_orders WHERE po_number = %s LIMIT 1",
                (clean_po_no,),
            )
            if cursor.fetchone():
                raise ValueError(f"Purchase order number '{clean_po_no}' already exists.")

            cursor.execute(
                "SELECT id, supplier_code, lead_time_days, is_active FROM suppliers WHERE id = %s LIMIT 1",
                (supplier_id,),
            )
            supplier = cursor.fetchone()
            if not supplier:
                raise LookupError(f"Supplier #{supplier_id} not found.")
            if not bool(supplier["is_active"]):
                raise ValueError(f"Supplier '{supplier['supplier_code']}' is inactive.")

            cursor.execute(
                "SELECT id, material_code, unit_cost, is_active FROM raw_materials WHERE id = %s LIMIT 1",
                (raw_material_id,),
            )
            material = cursor.fetchone()
            if not material:
                raise LookupError(f"Raw material #{raw_material_id} not found.")
            if not bool(material["is_active"]):
                raise ValueError(f"Raw material '{material['material_code']}' is inactive.")

            resolved_cost = (
                parse_nonneg_decimal(unit_cost, "Unit cost", scale="0.01")
                if unit_cost is not None and str(unit_cost).strip() != ""
                else Decimal(str(material["unit_cost"]))
            )

            if expected_delivery_date is not None and str(expected_delivery_date).strip() != "":
                parsed_expected = parse_iso_date(expected_delivery_date, "Expected delivery date")
            else:
                parsed_expected = parsed_order_date + timedelta(
                    days=int(supplier["lead_time_days"])
                )

            if parsed_expected < parsed_order_date:
                raise ValueError("Expected delivery date must be on or after the order date.")

            cursor.execute(
                """
                INSERT INTO purchase_orders (
                    po_number, supplier_id, raw_material_id, quantity_ordered,
                    quantity_received, unit_cost, order_date, expected_delivery_date,
                    status, notes, created_by, updated_by
                )
                VALUES (%s, %s, %s, %s, 0.000, %s, %s, %s, 'ordered', %s, %s, %s)
                """,
                (
                    clean_po_no,
                    supplier_id,
                    raw_material_id,
                    qty_dec,
                    resolved_cost,
                    parsed_order_date,
                    parsed_expected,
                    (notes or "").strip() or None,
                    actor_pk,
                    actor_pk,
                ),
            )
            po_id = int(cursor.lastrowid)
            log_action(
                "CREATE",
                "purchase_orders",
                po_id,
                f"Created PO '{clean_po_no}' for {qty_dec} of '{material['material_code']}'",
                new_values={
                    "po_number": clean_po_no,
                    "supplier_code": supplier["supplier_code"],
                    "material_code": material["material_code"],
                    "quantity_ordered": str(qty_dec),
                    "unit_cost": str(resolved_cost),
                    "expected_delivery_date": str(parsed_expected),
                },
                actor=actor,
                cursor=cursor,
            )
    except IntegrityError as exc:
        raise ValueError(f"Purchase order '{clean_po_no}' conflicts with an existing record.") from exc

    return get_purchase_order(po_id) or {"id": po_id, "po_number": clean_po_no}


def receive_purchase_order_delivery(
    po_id: int,
    *,
    received_quantity: Any,
    received_date: Any = None,
    notes: str | None = None,
    actor: Any = None,
) -> dict[str, Any]:
    """Log an incoming supplier PO delivery and atomically auto-increment material stock."""
    actor_pk, _, _ = require_actor_role(
        actor, ROLES_ALL_STAFF, "log incoming supplier delivery"
    )
    qty_in = parse_positive_decimal(received_quantity, "Received quantity", scale="0.001")
    parsed_received_date = parse_iso_date(received_date or date.today(), "Received date")

    with db_transaction() as cursor:
        cursor.execute(
            """
            SELECT id, po_number, raw_material_id, quantity_ordered,
                   quantity_received, status, notes
            FROM purchase_orders
            WHERE id = %s
            FOR UPDATE
            """,
            (po_id,),
        )
        po = cursor.fetchone()
        if not po:
            raise LookupError(f"Purchase order #{po_id} not found.")
        if po["status"] in {"received", "cancelled"}:
            raise ValueError(
                f"Purchase order '{po['po_number']}' is '{po['status']}' and cannot receive deliveries."
            )

        ordered = Decimal(str(po["quantity_ordered"]))
        already_received = Decimal(str(po["quantity_received"]))
        remaining = (ordered - already_received).quantize(Decimal("0.001"))

        if qty_in > remaining:
            raise ValueError(
                f"Received quantity ({qty_in}) exceeds remaining open balance ({remaining}) "
                f"on PO '{po['po_number']}'."
            )

        mat_id = int(po["raw_material_id"])
        cursor.execute(
            """
            SELECT id, material_code, unit_of_measure, current_stock
            FROM raw_materials
            WHERE id = %s
            FOR UPDATE
            """,
            (mat_id,),
        )
        mat = cursor.fetchone()
        if not mat:
            raise LookupError(f"Linked raw material #{mat_id} not found.")

        old_stock = Decimal(str(mat["current_stock"]))
        new_stock = (old_stock + qty_in).quantize(Decimal("0.001"))
        new_received = (already_received + qty_in).quantize(Decimal("0.001"))
        new_status = "received" if new_received >= ordered else "partially_received"
        final_received_date = parsed_received_date if new_status == "received" else None

        clean_note = (notes or "").strip()
        combined_notes = po.get("notes") or ""
        if clean_note:
            combined_notes = f"{combined_notes}\n[{parsed_received_date}] {clean_note}".strip()

        cursor.execute(
            """
            UPDATE raw_materials
            SET current_stock = %s, updated_by = %s
            WHERE id = %s
            """,
            (new_stock, actor_pk, mat_id),
        )
        cursor.execute(
            """
            UPDATE purchase_orders
            SET quantity_received = %s,
                status = %s,
                received_date = COALESCE(%s, received_date),
                notes = %s,
                updated_by = %s
            WHERE id = %s
            """,
            (
                new_received,
                new_status,
                final_received_date,
                combined_notes or None,
                actor_pk,
                po_id,
            ),
        )

        log_action(
            "UPDATE",
            "raw_materials",
            mat_id,
            f"Supplier delivery (+{qty_in} {mat['unit_of_measure']}) from PO '{po['po_number']}'",
            old_values={"current_stock": str(old_stock)},
            new_values={
                "current_stock": str(new_stock),
                "received_qty": str(qty_in),
                "po_number": po["po_number"],
            },
            actor=actor,
            cursor=cursor,
        )
        log_action(
            "STATUS_CHANGE",
            "purchase_orders",
            po_id,
            f"Logged delivery of {qty_in} on PO '{po['po_number']}' ({new_status})",
            old_values={
                "quantity_received": str(already_received),
                "status": po["status"],
            },
            new_values={
                "quantity_received": str(new_received),
                "status": new_status,
            },
            actor=actor,
            cursor=cursor,
        )

    return get_purchase_order(po_id) or {"id": po_id, "status": new_status}


def log_direct_supplier_delivery(
    *,
    supplier_id: int,
    raw_material_id: int,
    quantity_received: Any,
    unit_cost: Any = None,
    delivery_date: Any = None,
    notes: str | None = None,
    actor: Any = None,
) -> dict[str, Any]:
    """Log an unscheduled supplier delivery directly, recording a completed PO & stock increment."""
    actor_pk, _, _ = require_actor_role(
        actor, ROLES_ALL_STAFF, "log direct supplier delivery"
    )
    qty_in = parse_positive_decimal(quantity_received, "Delivered quantity", scale="0.001")
    parsed_date = parse_iso_date(delivery_date or date.today(), "Delivery date")
    po_no = _generate_po_number("PO-RCV", parsed_date)

    with db_transaction() as cursor:
        cursor.execute(
            "SELECT id, supplier_code, is_active FROM suppliers WHERE id = %s LIMIT 1",
            (supplier_id,),
        )
        sup = cursor.fetchone()
        if not sup:
            raise LookupError(f"Supplier #{supplier_id} not found.")
        if not bool(sup["is_active"]):
            raise ValueError(f"Supplier '{sup['supplier_code']}' is inactive.")

        cursor.execute(
            """
            SELECT id, material_code, unit_of_measure, current_stock, unit_cost
            FROM raw_materials
            WHERE id = %s
            FOR UPDATE
            """,
            (raw_material_id,),
        )
        mat = cursor.fetchone()
        if not mat:
            raise LookupError(f"Raw material #{raw_material_id} not found.")

        resolved_cost = (
            parse_nonneg_decimal(unit_cost, "Unit cost", scale="0.01")
            if unit_cost is not None and str(unit_cost).strip() != ""
            else Decimal(str(mat["unit_cost"]))
        )
        old_stock = Decimal(str(mat["current_stock"]))
        new_stock = (old_stock + qty_in).quantize(Decimal("0.001"))

        cursor.execute(
            "UPDATE raw_materials SET current_stock = %s, updated_by = %s WHERE id = %s",
            (new_stock, actor_pk, raw_material_id),
        )
        cursor.execute(
            """
            INSERT INTO purchase_orders (
                po_number, supplier_id, raw_material_id, quantity_ordered,
                quantity_received, unit_cost, order_date, expected_delivery_date,
                received_date, status, notes, created_by, updated_by
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'received', %s, %s, %s)
            """,
            (
                po_no,
                supplier_id,
                raw_material_id,
                qty_in,
                qty_in,
                resolved_cost,
                parsed_date,
                parsed_date,
                parsed_date,
                (notes or "").strip() or "Direct supplier delivery receipt",
                actor_pk,
                actor_pk,
            ),
        )
        po_id = int(cursor.lastrowid)

        log_action(
            "UPDATE",
            "raw_materials",
            raw_material_id,
            f"Direct supplier delivery (+{qty_in} {mat['unit_of_measure']}) from '{sup['supplier_code']}'",
            old_values={"current_stock": str(old_stock)},
            new_values={
                "current_stock": str(new_stock),
                "received_qty": str(qty_in),
                "po_number": po_no,
            },
            actor=actor,
            cursor=cursor,
        )
        log_action(
            "CREATE",
            "purchase_orders",
            po_id,
            f"Recorded direct delivery PO '{po_no}' ({qty_in} of '{mat['material_code']}')",
            new_values={
                "po_number": po_no,
                "supplier_code": sup["supplier_code"],
                "material_code": mat["material_code"],
                "quantity_received": str(qty_in),
            },
            actor=actor,
            cursor=cursor,
        )

    return get_purchase_order(po_id) or {"id": po_id, "po_number": po_no, "status": "received"}
