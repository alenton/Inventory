"""Customer orders, ACID BOM material deduction, and deadline readiness service."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import date, datetime, time, timezone
from decimal import Decimal, ROUND_HALF_UP
import secrets
from typing import Any

from mysql.connector import IntegrityError

from app.db import db_transaction, fetch_all, fetch_one
from app.security import require_actor_role
from app.services.audit_service import log_action
from app.services.validators import parse_iso_date, parse_optional_time, parse_positive_int

VALID_PRIORITIES = frozenset({"low", "normal", "high", "urgent"})
VALID_ORDER_STATUSES = frozenset(
    {"pending", "in_production", "ready", "shipped", "delivered", "cancelled"}
)
ACTIVE_ORDER_STATUSES = frozenset({"pending", "in_production", "ready"})
PRODUCTION_DEDUCT_STATUSES = frozenset({"in_production", "ready", "shipped", "delivered"})

BUCKET_OVERDUE = "Overdue"
BUCKET_UNDER_48H = "Due in Less Than 48 Hours"
BUCKET_THIS_WEEK = "Due This Week"
BUCKET_ON_TRACK = "On Track"
BUCKET_COMPLETED = "Completed"
BUCKET_CANCELLED = "Cancelled"

ROLES_ALL_STAFF = frozenset({"admin", "manager", "staff"})


class InsufficientMaterialError(ValueError):
    """Raised when raw material stock cannot fulfill an order's BOM requirements."""

    def __init__(self, message: str, shortages: list[dict[str, Any]]) -> None:
        super().__init__(message)
        self.shortages = shortages


def _combine_due_datetime(due_date: date, due_time: Any) -> datetime:
    """Combine MySQL ``DATE`` and optional ``TIME`` (or ``timedelta``) into a datetime."""
    parsed_time = parse_optional_time(due_time)
    cutoff = parsed_time if parsed_time is not None else time(23, 59, 59)
    return datetime.combine(due_date, cutoff)


def classify_order_deadline(
    due_date: date,
    due_time: Any,
    status: str,
    *,
    now: datetime | None = None,
) -> tuple[str, float]:
    """Classify an order into deadline urgency buckets and compute hours remaining."""
    ref_now = now or datetime.now()
    due_dt = _combine_due_datetime(due_date, due_time)
    hours_remaining = round((due_dt - ref_now).total_seconds() / 3600.0, 2)

    normalized_status = (status or "").strip().lower()
    if normalized_status in {"delivered", "shipped"}:
        return BUCKET_COMPLETED, hours_remaining
    if normalized_status == "cancelled":
        return BUCKET_CANCELLED, hours_remaining

    if hours_remaining < 0:
        return BUCKET_OVERDUE, hours_remaining
    if hours_remaining < 48.0:
        return BUCKET_UNDER_48H, hours_remaining
    if hours_remaining <= 168.0:
        return BUCKET_THIS_WEEK, hours_remaining
    return BUCKET_ON_TRACK, hours_remaining


def compute_bom_requirements_for_items(
    items: Sequence[tuple[int, int]],
    *,
    cursor: Any = None,
) -> list[dict[str, Any]]:
    """Aggregate effective BOM raw-material quantities for ``(product_id, quantity)`` pairs."""
    qty_by_product: dict[int, int] = defaultdict(int)
    for pid, qty in items:
        if qty > 0:
            qty_by_product[int(pid)] += int(qty)

    if not qty_by_product:
        return []

    placeholders = ", ".join(["%s"] * len(qty_by_product))
    sql = f"""
        SELECT bom.product_id, bom.raw_material_id, bom.effective_quantity_per_unit,
               rm.material_code, rm.name AS material_name, rm.unit_of_measure,
               rm.current_stock
        FROM bill_of_materials bom
        INNER JOIN raw_materials rm ON rm.id = bom.raw_material_id
        WHERE bom.product_id IN ({placeholders})
        ORDER BY bom.raw_material_id ASC
    """
    params = tuple(qty_by_product.keys())
    if cursor is not None:
        cursor.execute(sql, params)
        bom_rows = cursor.fetchall()
    else:
        bom_rows = fetch_all(sql, params)

    aggregated: dict[int, dict[str, Any]] = {}
    for row in bom_rows:
        pid = int(row["product_id"])
        mid = int(row["raw_material_id"])
        order_qty = Decimal(qty_by_product[pid])
        per_unit = Decimal(str(row["effective_quantity_per_unit"]))
        needed = per_unit * order_qty

        if mid not in aggregated:
            aggregated[mid] = {
                "raw_material_id": mid,
                "material_code": row["material_code"],
                "material_name": row["material_name"],
                "unit_of_measure": row["unit_of_measure"],
                "current_stock": Decimal(str(row["current_stock"])),
                "required_qty": Decimal("0.000"),
            }
        aggregated[mid]["required_qty"] += needed

    requirements = []
    for mid in sorted(aggregated):
        entry = aggregated[mid]
        entry["required_qty"] = entry["required_qty"].quantize(
            Decimal("0.001"), rounding=ROUND_HALF_UP
        )
        requirements.append(entry)
    return requirements


def calculate_order_bom_requirements(order_id: int) -> list[dict[str, Any]]:
    """Compute aggregated BOM material needs for an existing customer order."""
    item_rows = fetch_all(
        "SELECT product_id, quantity FROM order_items WHERE order_id = %s",
        (order_id,),
    )
    pairs = [(int(r["product_id"]), int(r["quantity"])) for r in item_rows]
    return compute_bom_requirements_for_items(pairs)


def _deduct_order_materials_in_txn(
    cursor: Any,
    *,
    order_id: int,
    order_number: str,
    actor: Any,
    actor_pk: int,
) -> list[dict[str, Any]]:
    """Atomically deduct BOM raw materials for an order inside an active transaction."""
    cursor.execute(
        "SELECT product_id, quantity FROM order_items WHERE order_id = %s",
        (order_id,),
    )
    items = [(int(r["product_id"]), int(r["quantity"])) for r in cursor.fetchall()]
    requirements = compute_bom_requirements_for_items(items, cursor=cursor)
    deducted_summary: list[dict[str, Any]] = []

    if requirements:
        mat_ids = [req["raw_material_id"] for req in requirements]
        placeholders = ", ".join(["%s"] * len(mat_ids))
        # Deterministic ascending id lock order prevents multi-order deadlocks.
        cursor.execute(
            f"""
            SELECT id, material_code, name, unit_of_measure, current_stock
            FROM raw_materials
            WHERE id IN ({placeholders})
            ORDER BY id ASC
            FOR UPDATE
            """,
            tuple(mat_ids),
        )
        locked_materials = {int(row["id"]): row for row in cursor.fetchall()}

        shortages: list[dict[str, Any]] = []
        for req in requirements:
            mid = req["raw_material_id"]
            mat = locked_materials.get(mid)
            available = Decimal(str(mat["current_stock"])) if mat else Decimal("0.000")
            needed = req["required_qty"]
            if available < needed:
                shortages.append(
                    {
                        "raw_material_id": mid,
                        "material_code": req["material_code"],
                        "material_name": req["material_name"],
                        "unit_of_measure": req["unit_of_measure"],
                        "required_qty": str(needed),
                        "available_qty": str(available),
                        "shortage_qty": str((needed - available).quantize(Decimal("0.001"))),
                    }
                )

        if shortages:
            codes = ", ".join(
                f"{s['material_code']} (need {s['required_qty']}, have {s['available_qty']} {s['unit_of_measure']})"
                for s in shortages
            )
            raise InsufficientMaterialError(
                f"Insufficient raw materials to move order '{order_number}' into production: {codes}",
                shortages=shortages,
            )

        for req in requirements:
            mid = req["raw_material_id"]
            mat = locked_materials[mid]
            old_stock = Decimal(str(mat["current_stock"]))
            needed = req["required_qty"]
            new_stock = (old_stock - needed).quantize(Decimal("0.001"))

            cursor.execute(
                "UPDATE raw_materials SET current_stock = %s, updated_by = %s WHERE id = %s",
                (new_stock, actor_pk, mid),
            )
            log_action(
                "UPDATE",
                "raw_materials",
                mid,
                f"BOM deduction ({needed} {req['unit_of_measure']}) for order '{order_number}'",
                old_values={"current_stock": str(old_stock)},
                new_values={
                    "current_stock": str(new_stock),
                    "deducted": str(needed),
                    "order_number": order_number,
                },
                actor=actor,
                cursor=cursor,
            )
            deducted_summary.append(
                {
                    "material_code": req["material_code"],
                    "deducted": str(needed),
                    "remaining_stock": str(new_stock),
                }
            )

    cursor.execute(
        "UPDATE customer_orders SET bom_deducted = 1, updated_by = %s WHERE id = %s",
        (actor_pk, order_id),
    )
    return deducted_summary


def _restore_order_materials_in_txn(
    cursor: Any,
    *,
    order_id: int,
    order_number: str,
    actor: Any,
    actor_pk: int,
) -> list[dict[str, Any]]:
    """Restore previously deducted BOM materials when a pre-shipment order is cancelled."""
    cursor.execute(
        "SELECT product_id, quantity FROM order_items WHERE order_id = %s",
        (order_id,),
    )
    items = [(int(r["product_id"]), int(r["quantity"])) for r in cursor.fetchall()]
    requirements = compute_bom_requirements_for_items(items, cursor=cursor)
    restored: list[dict[str, Any]] = []

    if requirements:
        mat_ids = [req["raw_material_id"] for req in requirements]
        placeholders = ", ".join(["%s"] * len(mat_ids))
        cursor.execute(
            f"""
            SELECT id, material_code, unit_of_measure, current_stock
            FROM raw_materials
            WHERE id IN ({placeholders})
            ORDER BY id ASC
            FOR UPDATE
            """,
            tuple(mat_ids),
        )
        locked_materials = {int(row["id"]): row for row in cursor.fetchall()}

        for req in requirements:
            mid = req["raw_material_id"]
            mat = locked_materials[mid]
            old_stock = Decimal(str(mat["current_stock"]))
            add_back = req["required_qty"]
            new_stock = (old_stock + add_back).quantize(Decimal("0.001"))

            cursor.execute(
                "UPDATE raw_materials SET current_stock = %s, updated_by = %s WHERE id = %s",
                (new_stock, actor_pk, mid),
            )
            log_action(
                "UPDATE",
                "raw_materials",
                mid,
                f"Restored BOM allocation ({add_back} {req['unit_of_measure']}) on cancel of '{order_number}'",
                old_values={"current_stock": str(old_stock)},
                new_values={
                    "current_stock": str(new_stock),
                    "restored": str(add_back),
                    "order_number": order_number,
                },
                actor=actor,
                cursor=cursor,
            )
            restored.append({"material_code": req["material_code"], "restored": str(add_back)})

    cursor.execute(
        "UPDATE customer_orders SET bom_deducted = 0, updated_by = %s WHERE id = %s",
        (actor_pk, order_id),
    )
    return restored


def _generate_order_number(order_date: date) -> str:
    return f"ORD-{order_date.strftime('%Y%m%d')}-{secrets.token_hex(2).upper()}"


def create_customer_order(
    *,
    customer_name: str,
    due_date: Any,
    items: Sequence[dict[str, Any]],
    order_number: str | None = None,
    order_date: Any = None,
    due_time: Any = None,
    priority: str = "normal",
    status: str = "pending",
    customer_phone: str | None = None,
    customer_email: str | None = None,
    notes: str | None = None,
    assigned_to: int | None = None,
    start_production: bool = False,
    actor: Any = None,
) -> dict[str, Any]:
    """Create a customer order and atomically deduct BOM materials if entering production."""
    actor_pk, _, _ = require_actor_role(actor, ROLES_ALL_STAFF, "create customer order")

    clean_customer = (customer_name or "").strip()
    if not clean_customer:
        raise ValueError("Customer name is required.")

    parsed_order_date = parse_iso_date(order_date or date.today(), "Order date")
    parsed_due_date = parse_iso_date(due_date, "Due date")
    if parsed_due_date < parsed_order_date:
        raise ValueError("Due date must be on or after the order date.")

    parsed_due_time = parse_optional_time(due_time, "Due time")
    clean_priority = (priority or "normal").strip().lower()
    if clean_priority not in VALID_PRIORITIES:
        raise ValueError(f"Invalid priority '{priority}'.")

    target_status = "in_production" if start_production else (status or "pending").strip().lower()
    if target_status not in VALID_ORDER_STATUSES:
        raise ValueError(f"Invalid order status '{target_status}'.")
    if target_status == "cancelled":
        raise ValueError("Cannot create a new order directly in cancelled status.")

    merged_items: dict[int, int] = defaultdict(int)
    for item in items:
        pid = parse_positive_int(item.get("product_id"), "Product ID")
        qty = parse_positive_int(item.get("quantity"), "Item quantity")
        merged_items[pid] += qty

    if not merged_items:
        raise ValueError("At least one product line item is required.")

    clean_order_no = (order_number or "").strip().upper() or _generate_order_number(
        parsed_order_date
    )

    try:
        with db_transaction() as cursor:
            cursor.execute(
                "SELECT id FROM customer_orders WHERE order_number = %s LIMIT 1",
                (clean_order_no,),
            )
            if cursor.fetchone():
                raise ValueError(f"Order number '{clean_order_no}' already exists.")

            if assigned_to is not None:
                cursor.execute(
                    "SELECT id FROM users WHERE id = %s AND is_active = 1 LIMIT 1",
                    (int(assigned_to),),
                )
                if not cursor.fetchone():
                    raise LookupError(f"Assigned user #{assigned_to} not found or inactive.")

            placeholders = ", ".join(["%s"] * len(merged_items))
            cursor.execute(
                f"""
                SELECT id, sku, unit_price, is_active
                FROM products
                WHERE id IN ({placeholders})
                """,
                tuple(merged_items.keys()),
            )
            product_map = {int(r["id"]): r for r in cursor.fetchall()}

            total_amount = Decimal("0.00")
            line_rows: list[tuple[int, int, Decimal]] = []
            for pid, qty in merged_items.items():
                prod = product_map.get(pid)
                if not prod:
                    raise LookupError(f"Product #{pid} not found.")
                if not bool(prod["is_active"]):
                    raise ValueError(f"Product '{prod['sku']}' is archived and cannot be ordered.")
                price = Decimal(str(prod["unit_price"]))
                total_amount += (price * Decimal(qty)).quantize(Decimal("0.01"))
                line_rows.append((pid, qty, price))

            cursor.execute(
                """
                INSERT INTO customer_orders (
                    order_number, customer_name, customer_phone, customer_email,
                    order_date, due_date, due_time, priority, status, total_amount,
                    bom_deducted, fulfilled_at, notes, assigned_to, created_by, updated_by
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 0, %s, %s, %s, %s, %s)
                """,
                (
                    clean_order_no,
                    clean_customer,
                    (customer_phone or "").strip() or None,
                    (customer_email or "").strip() or None,
                    parsed_order_date,
                    parsed_due_date,
                    parsed_due_time,
                    clean_priority,
                    target_status,
                    total_amount,
                    datetime.now(timezone.utc).replace(tzinfo=None)
                    if target_status == "delivered"
                    else None,
                    (notes or "").strip() or None,
                    assigned_to,
                    actor_pk,
                    actor_pk,
                ),
            )
            order_id = int(cursor.lastrowid)

            cursor.executemany(
                """
                INSERT INTO order_items (order_id, product_id, quantity, unit_price)
                VALUES (%s, %s, %s, %s)
                """,
                [(order_id, pid, qty, price) for pid, qty, price in line_rows],
            )

            deducted: list[dict[str, Any]] = []
            if target_status in PRODUCTION_DEDUCT_STATUSES:
                deducted = _deduct_order_materials_in_txn(
                    cursor,
                    order_id=order_id,
                    order_number=clean_order_no,
                    actor=actor,
                    actor_pk=actor_pk,
                )

            if target_status == "delivered":
                _record_order_sales_history_in_txn(
                    cursor,
                    order_id=order_id,
                    sale_date=parsed_order_date,
                    line_rows=line_rows,
                    actor_pk=actor_pk,
                )

            log_action(
                "CREATE",
                "customer_orders",
                order_id,
                f"Created order '{clean_order_no}' ({target_status})",
                new_values={
                    "order_number": clean_order_no,
                    "customer_name": clean_customer,
                    "due_date": str(parsed_due_date),
                    "status": target_status,
                    "total_amount": str(total_amount),
                    "bom_deducted": 1 if target_status in PRODUCTION_DEDUCT_STATUSES else 0,
                    "materials_deducted": deducted,
                },
                actor=actor,
                cursor=cursor,
            )
    except IntegrityError as exc:
        raise ValueError(f"Order '{clean_order_no}' conflicts with an existing record.") from exc

    return get_order_with_readiness(order_id) or {"id": order_id, "order_number": clean_order_no}


def _record_order_sales_history_in_txn(
    cursor: Any,
    *,
    order_id: int,
    sale_date: date,
    line_rows: Sequence[tuple[int, int, Decimal]],
    actor_pk: int,
) -> None:
    """Record ``sales_history`` lines once when a customer order is delivered."""
    cursor.execute("SELECT COUNT(*) AS cnt FROM sales_history WHERE order_id = %s", (order_id,))
    if int(cursor.fetchone()["cnt"]) > 0:
        return
    cursor.executemany(
        """
        INSERT INTO sales_history (
            product_id, order_id, sale_date, quantity_sold, unit_price,
            sales_channel, recorded_by
        )
        VALUES (%s, %s, %s, %s, %s, 'custom_order', %s)
        """,
        [(pid, order_id, sale_date, qty, price, actor_pk) for pid, qty, price in line_rows],
    )


def transition_order_status(
    order_id: int,
    new_status: str,
    *,
    restore_bom_on_cancel: bool = True,
    actor: Any = None,
) -> dict[str, Any]:
    """Transition an order status with ACID BOM deduction or cancellation restoration."""
    actor_pk, _, _ = require_actor_role(actor, ROLES_ALL_STAFF, "update order status")
    target_status = (new_status or "").strip().lower()
    if target_status not in VALID_ORDER_STATUSES:
        raise ValueError(f"Invalid order status '{new_status}'.")

    with db_transaction() as cursor:
        cursor.execute(
            """
            SELECT id, order_number, status, bom_deducted, order_date
            FROM customer_orders
            WHERE id = %s
            FOR UPDATE
            """,
            (order_id,),
        )
        order = cursor.fetchone()
        if not order:
            raise LookupError(f"Customer order #{order_id} not found.")

        old_status = str(order["status"])
        if old_status == target_status:
            return get_order_with_readiness(order_id) or {"id": order_id, "status": target_status}

        if old_status in {"delivered", "cancelled"}:
            raise ValueError(
                f"Order '{order['order_number']}' is '{old_status}' and cannot be transitioned to '{target_status}'."
            )

        deducted: list[dict[str, Any]] = []
        restored: list[dict[str, Any]] = []

        if target_status in PRODUCTION_DEDUCT_STATUSES and not bool(order["bom_deducted"]):
            deducted = _deduct_order_materials_in_txn(
                cursor,
                order_id=order_id,
                order_number=str(order["order_number"]),
                actor=actor,
                actor_pk=actor_pk,
            )
        elif (
            target_status == "cancelled"
            and bool(order["bom_deducted"])
            and old_status in {"pending", "in_production", "ready"}
            and restore_bom_on_cancel
        ):
            restored = _restore_order_materials_in_txn(
                cursor,
                order_id=order_id,
                order_number=str(order["order_number"]),
                actor=actor,
                actor_pk=actor_pk,
            )

        fulfilled_at = (
            datetime.now(timezone.utc).replace(tzinfo=None)
            if target_status == "delivered"
            else None
        )
        cursor.execute(
            """
            UPDATE customer_orders
            SET status = %s,
                fulfilled_at = COALESCE(%s, fulfilled_at),
                updated_by = %s
            WHERE id = %s
            """,
            (target_status, fulfilled_at, actor_pk, order_id),
        )

        if target_status == "delivered":
            cursor.execute(
                "SELECT product_id, quantity, unit_price FROM order_items WHERE order_id = %s",
                (order_id,),
            )
            lines = [
                (int(r["product_id"]), int(r["quantity"]), Decimal(str(r["unit_price"])))
                for r in cursor.fetchall()
            ]
            _record_order_sales_history_in_txn(
                cursor,
                order_id=order_id,
                sale_date=date.today(),
                line_rows=lines,
                actor_pk=actor_pk,
            )

        log_action(
            "STATUS_CHANGE",
            "customer_orders",
            order_id,
            f"Order '{order['order_number']}' status changed: {old_status} -> {target_status}",
            old_values={"status": old_status, "bom_deducted": int(order["bom_deducted"])},
            new_values={
                "status": target_status,
                "materials_deducted": deducted,
                "materials_restored": restored,
            },
            actor=actor,
            cursor=cursor,
        )

    return get_order_with_readiness(order_id) or {"id": order_id, "status": target_status}


# ---------------------------------------------------------------------------
# Phase 12: Order Deadline & Material-Readiness Tracker
# ---------------------------------------------------------------------------


def _enrich_orders_with_readiness(
    orders: list[dict[str, Any]],
    *,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Batch-compute deadline urgency buckets and BOM sufficiency for order rows."""
    if not orders:
        return []

    ref_now = now or datetime.now()
    order_ids = [int(o["id"]) for o in orders]
    placeholders = ", ".join(["%s"] * len(order_ids))

    item_rows = fetch_all(
        f"""
        SELECT oi.order_id, oi.product_id, oi.quantity, oi.unit_price, oi.line_total,
               p.sku, p.name AS product_name
        FROM order_items oi
        INNER JOIN products p ON p.id = oi.product_id
        WHERE oi.order_id IN ({placeholders})
        ORDER BY oi.order_id ASC, p.sku ASC
        """,
        tuple(order_ids),
    )

    items_by_order: dict[int, list[dict[str, Any]]] = defaultdict(list)
    product_ids: set[int] = set()
    for row in item_rows:
        oid = int(row["order_id"])
        items_by_order[oid].append(row)
        product_ids.add(int(row["product_id"]))

    bom_by_product: dict[int, list[dict[str, Any]]] = defaultdict(list)
    if product_ids:
        prod_placeholders = ", ".join(["%s"] * len(product_ids))
        bom_rows = fetch_all(
            f"""
            SELECT bom.product_id, bom.raw_material_id, bom.effective_quantity_per_unit,
                   rm.material_code, rm.name AS material_name, rm.unit_of_measure,
                   rm.current_stock
            FROM bill_of_materials bom
            INNER JOIN raw_materials rm ON rm.id = bom.raw_material_id
            WHERE bom.product_id IN ({prod_placeholders})
            ORDER BY bom.raw_material_id ASC
            """,
            tuple(product_ids),
        )
        for b in bom_rows:
            bom_by_product[int(b["product_id"])].append(b)

    for order in orders:
        oid = int(order["id"])
        bucket, hours_remaining = classify_order_deadline(
            order["due_date"], order.get("due_time"), order["status"], now=ref_now
        )
        order["due_datetime"] = _combine_due_datetime(order["due_date"], order.get("due_time"))
        order["deadline_bucket"] = bucket
        order["hours_remaining"] = hours_remaining
        order["items"] = items_by_order.get(oid, [])

        # Aggregate BOM material needs for this order.
        mat_needs: dict[int, dict[str, Any]] = {}
        for item in order["items"]:
            pid = int(item["product_id"])
            order_qty = Decimal(int(item["quantity"]))
            for b in bom_by_product.get(pid, []):
                mid = int(b["raw_material_id"])
                needed = Decimal(str(b["effective_quantity_per_unit"])) * order_qty
                if mid not in mat_needs:
                    mat_needs[mid] = {
                        "raw_material_id": mid,
                        "material_code": b["material_code"],
                        "material_name": b["material_name"],
                        "unit_of_measure": b["unit_of_measure"],
                        "available_qty": Decimal(str(b["current_stock"])),
                        "required_qty": Decimal("0.000"),
                    }
                mat_needs[mid]["required_qty"] += needed

        requirements: list[dict[str, Any]] = []
        shortages: list[dict[str, Any]] = []
        for mid in sorted(mat_needs):
            entry = mat_needs[mid]
            req_qty = entry["required_qty"].quantize(Decimal("0.001"), rounding=ROUND_HALF_UP)
            avail_qty = entry["available_qty"]
            entry["required_qty"] = req_qty
            requirements.append(entry)
            if not bool(order["bom_deducted"]) and avail_qty < req_qty:
                shortages.append(
                    {
                        "raw_material_id": mid,
                        "material_code": entry["material_code"],
                        "material_name": entry["material_name"],
                        "unit_of_measure": entry["unit_of_measure"],
                        "required_qty": req_qty,
                        "available_qty": avail_qty,
                        "shortage_qty": (req_qty - avail_qty).quantize(Decimal("0.001")),
                    }
                )

        order["material_requirements"] = requirements
        order["material_shortages"] = shortages
        if bool(order["bom_deducted"]):
            order["material_status"] = "allocated"
            order["is_material_sufficient"] = True
        elif not requirements:
            order["material_status"] = "no_bom"
            order["is_material_sufficient"] = True
        elif shortages:
            order["material_status"] = "insufficient"
            order["is_material_sufficient"] = False
        else:
            order["material_status"] = "sufficient"
            order["is_material_sufficient"] = True

    return orders


def get_order_with_readiness(
    order_id: int,
    *,
    now: datetime | None = None,
    actor: Any = None,
) -> dict[str, Any] | None:
    """Fetch a single order enriched with deadline bucket and material readiness."""
    if actor is not None:
        require_actor_role(actor, ROLES_ALL_STAFF, "view order")

    row = fetch_one(
        """
        SELECT co.id, co.order_number, co.customer_name, co.customer_phone, co.customer_email,
               co.order_date, co.due_date, co.due_time, co.priority, co.status, co.total_amount,
               co.bom_deducted, co.fulfilled_at, co.notes, co.assigned_to,
               u.user_id AS assigned_handle
        FROM customer_orders co
        LEFT JOIN users u ON u.id = co.assigned_to
        WHERE co.id = %s
        LIMIT 1
        """,
        (order_id,),
    )
    if not row:
        return None
    return _enrich_orders_with_readiness([row], now=now)[0]


def list_orders_with_readiness(
    *,
    status: str | None = None,
    bucket: str | None = None,
    include_completed: bool = True,
    now: datetime | None = None,
    actor: Any = None,
) -> list[dict[str, Any]]:
    """List customer orders classified by deadline bucket and raw-material sufficiency."""
    if actor is not None:
        require_actor_role(actor, ROLES_ALL_STAFF, "view orders")

    conditions: list[str] = []
    params: list[Any] = []
    if status and status.strip():
        conditions.append("co.status = %s")
        params.append(status.strip().lower())
    elif not include_completed:
        conditions.append("co.status IN ('pending', 'in_production', 'ready')")

    where_sql = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    orders = fetch_all(
        f"""
        SELECT co.id, co.order_number, co.customer_name, co.customer_phone, co.customer_email,
               co.order_date, co.due_date, co.due_time, co.priority, co.status, co.total_amount,
               co.bom_deducted, co.fulfilled_at, co.notes, co.assigned_to,
               u.user_id AS assigned_handle
        FROM customer_orders co
        LEFT JOIN users u ON u.id = co.assigned_to
        {where_sql}
        ORDER BY co.due_date ASC, co.due_time ASC, FIELD(co.priority, 'urgent', 'high', 'normal', 'low')
        """,
        tuple(params),
    )

    enriched = _enrich_orders_with_readiness(orders, now=now)
    if bucket and bucket.strip():
        return [o for o in enriched if o["deadline_bucket"] == bucket.strip()]
    return enriched


def get_deadline_dashboard_summary(
    *,
    now: datetime | None = None,
    actor: Any = None,
) -> dict[str, Any]:
    """Group active customer orders into deadline buckets and flag material-blocked orders."""
    active_orders = list_orders_with_readiness(
        include_completed=False,
        now=now,
        actor=actor,
    )
    buckets: dict[str, list[dict[str, Any]]] = {
        BUCKET_OVERDUE: [],
        BUCKET_UNDER_48H: [],
        BUCKET_THIS_WEEK: [],
        BUCKET_ON_TRACK: [],
    }
    for order in active_orders:
        b = order["deadline_bucket"]
        if b in buckets:
            buckets[b].append(order)

    material_blocked = [o for o in active_orders if not o["is_material_sufficient"]]
    return {
        "total_active": len(active_orders),
        "counts": {name: len(items) for name, items in buckets.items()},
        "material_blocked_count": len(material_blocked),
        "buckets": buckets,
        "orders": active_orders,
    }
