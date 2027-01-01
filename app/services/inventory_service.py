"""Inventory service: parameterized Product, Raw Material & BOM CRUD with RBAC."""

from __future__ import annotations

from decimal import Decimal
import os
from typing import Any

from mysql.connector import IntegrityError

from app.db import db_transaction, fetch_all, fetch_one
from app.security import require_actor_role
from app.services.audit_service import log_action
from app.services.validators import (
    CODE_IDENTIFIER_RE,
    parse_nonneg_decimal,
    parse_nonneg_int,
    parse_positive_decimal,
)

VALID_MATERIAL_CATEGORIES = frozenset(
    {"fabric", "trim", "thread", "packaging", "accessory", "other"}
)
VALID_UNITS_OF_MEASURE = frozenset(
    {"meters", "yards", "kg", "grams", "pieces", "spools", "rolls"}
)

ROLES_ALL_STAFF = frozenset({"admin", "manager", "staff"})
ROLES_MANAGER_ADMIN = frozenset({"admin", "manager"})
ROLES_ADMIN_ONLY = frozenset({"admin"})


def _get_default_threshold(setting_key: str, env_key: str, fallback: str) -> str:
    """Resolve a threshold default from ``system_settings`` or environment."""
    try:
        row = fetch_one(
            "SELECT setting_value FROM system_settings WHERE setting_key = %s LIMIT 1",
            (setting_key,),
        )
        if row and row.get("setting_value") is not None:
            return str(row["setting_value"])
    except Exception:
        pass
    return (os.getenv(env_key) or fallback).strip()


# ---------------------------------------------------------------------------
# Finished Products CRUD
# ---------------------------------------------------------------------------


def list_products(
    *,
    include_inactive: bool = False,
    category: str | None = None,
    search: str | None = None,
    low_stock_only: bool = False,
    actor: Any = None,
) -> list[dict[str, Any]]:
    """Return finished products filtered by status, category, search, or low-stock flag."""
    if actor is not None:
        require_actor_role(actor, ROLES_ALL_STAFF, "view products")

    conditions: list[str] = []
    params: list[Any] = []

    if not include_inactive:
        conditions.append("p.is_active = 1")
    if category and category.strip():
        conditions.append("p.category = %s")
        params.append(category.strip())
    if low_stock_only:
        conditions.append("p.current_stock <= p.reorder_level")
    if search and search.strip():
        term = f"%{search.strip()}%"
        conditions.append("(p.sku LIKE %s OR p.name LIKE %s OR p.category LIKE %s)")
        params.extend([term, term, term])

    where_sql = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    return fetch_all(
        f"""
        SELECT p.id, p.sku, p.name, p.category, p.size_variant, p.color_variant,
               p.unit_price, p.production_cost, p.current_stock, p.reorder_level,
               p.lead_time_days, p.description, p.is_active,
               (p.current_stock <= p.reorder_level) AS is_low_stock,
               p.updated_at
        FROM products p
        {where_sql}
        ORDER BY p.is_active DESC, is_low_stock DESC, p.sku ASC
        """,
        tuple(params),
    )


def get_product(product_id: int, *, actor: Any = None) -> dict[str, Any] | None:
    """Fetch a single product by primary key."""
    if actor is not None:
        require_actor_role(actor, ROLES_ALL_STAFF, "view product")
    return fetch_one(
        """
        SELECT id, sku, name, category, size_variant, color_variant,
               unit_price, production_cost, current_stock, reorder_level,
               lead_time_days, description, is_active, created_at, updated_at
        FROM products
        WHERE id = %s
        LIMIT 1
        """,
        (product_id,),
    )


def create_product(
    *,
    sku: str,
    name: str,
    category: str = "General",
    size_variant: str | None = None,
    color_variant: str | None = None,
    unit_price: Any = "0.00",
    production_cost: Any = "0.00",
    current_stock: Any = 0,
    reorder_level: Any = None,
    lead_time_days: Any = 3,
    description: str | None = None,
    actor: Any = None,
) -> dict[str, Any]:
    """Create a finished product SKU (``admin`` or ``manager``)."""
    actor_pk, _, _ = require_actor_role(actor, ROLES_MANAGER_ADMIN, "create product")

    clean_sku = (sku or "").strip().upper()
    clean_name = (name or "").strip()
    clean_category = (category or "General").strip() or "General"
    if not CODE_IDENTIFIER_RE.match(clean_sku):
        raise ValueError("SKU must be 2–40 alphanumeric/._- characters.")
    if not clean_name:
        raise ValueError("Product name is required.")

    price_dec = parse_nonneg_decimal(unit_price, "Unit price", scale="0.01")
    cost_dec = parse_nonneg_decimal(production_cost, "Production cost", scale="0.01")
    stock_int = parse_nonneg_int(current_stock, "Initial stock")
    lead_int = parse_nonneg_int(lead_time_days, "Lead time days")
    if reorder_level is None or str(reorder_level).strip() == "":
        default_thresh = _get_default_threshold(
            "global_product_low_stock_threshold", "LOW_STOCK_DEFAULT_THRESHOLD", "10"
        )
        reorder_int = parse_nonneg_int(default_thresh, "Reorder level")
    else:
        reorder_int = parse_nonneg_int(reorder_level, "Reorder level")

    try:
        with db_transaction() as cursor:
            cursor.execute("SELECT id FROM products WHERE sku = %s LIMIT 1", (clean_sku,))
            if cursor.fetchone():
                raise ValueError(f"Product SKU '{clean_sku}' already exists.")

            cursor.execute(
                """
                INSERT INTO products (
                    sku, name, category, size_variant, color_variant,
                    unit_price, production_cost, current_stock, reorder_level,
                    lead_time_days, description, is_active, created_by, updated_by
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 1, %s, %s)
                """,
                (
                    clean_sku,
                    clean_name,
                    clean_category,
                    (size_variant or "").strip() or None,
                    (color_variant or "").strip() or None,
                    price_dec,
                    cost_dec,
                    stock_int,
                    reorder_int,
                    lead_int,
                    (description or "").strip() or None,
                    actor_pk,
                    actor_pk,
                ),
            )
            new_id = int(cursor.lastrowid)
            log_action(
                "CREATE",
                "products",
                new_id,
                f"Created product '{clean_sku}' ({clean_name})",
                new_values={
                    "sku": clean_sku,
                    "name": clean_name,
                    "category": clean_category,
                    "unit_price": str(price_dec),
                    "current_stock": stock_int,
                    "reorder_level": reorder_int,
                },
                actor=actor,
                cursor=cursor,
            )
    except IntegrityError as exc:
        raise ValueError(f"Product SKU '{clean_sku}' conflicts with an existing product.") from exc

    return get_product(new_id) or {"id": new_id, "sku": clean_sku}


def update_product(
    product_id: int,
    *,
    name: str,
    category: str = "General",
    size_variant: str | None = None,
    color_variant: str | None = None,
    unit_price: Any = None,
    production_cost: Any = None,
    reorder_level: Any = None,
    lead_time_days: Any = None,
    description: str | None = None,
    actor: Any = None,
) -> dict[str, Any]:
    """Update product metadata (price modifications are restricted to ``admin``)."""
    actor_pk, _, actor_role = require_actor_role(actor, ROLES_MANAGER_ADMIN, "update product")

    clean_name = (name or "").strip()
    clean_category = (category or "General").strip() or "General"
    if not clean_name:
        raise ValueError("Product name is required.")

    with db_transaction() as cursor:
        cursor.execute(
            """
            SELECT id, sku, name, category, size_variant, color_variant,
                   unit_price, production_cost, reorder_level, lead_time_days, description
            FROM products WHERE id = %s LIMIT 1
            """,
            (product_id,),
        )
        existing = cursor.fetchone()
        if not existing:
            raise LookupError(f"Product #{product_id} not found.")

        next_price = (
            parse_nonneg_decimal(unit_price, "Unit price", scale="0.01")
            if unit_price is not None and str(unit_price).strip() != ""
            else Decimal(str(existing["unit_price"]))
        )
        if next_price != Decimal(str(existing["unit_price"])) and actor_role != "admin":
            raise PermissionError("Only administrators can override product unit prices.")

        next_cost = (
            parse_nonneg_decimal(production_cost, "Production cost", scale="0.01")
            if production_cost is not None and str(production_cost).strip() != ""
            else Decimal(str(existing["production_cost"]))
        )
        next_reorder = (
            parse_nonneg_int(reorder_level, "Reorder level")
            if reorder_level is not None and str(reorder_level).strip() != ""
            else int(existing["reorder_level"])
        )
        next_lead = (
            parse_nonneg_int(lead_time_days, "Lead time days")
            if lead_time_days is not None and str(lead_time_days).strip() != ""
            else int(existing["lead_time_days"])
        )

        old_values = {
            "name": existing["name"],
            "category": existing["category"],
            "unit_price": str(existing["unit_price"]),
            "production_cost": str(existing["production_cost"]),
            "reorder_level": int(existing["reorder_level"]),
        }
        new_values = {
            "name": clean_name,
            "category": clean_category,
            "unit_price": str(next_price),
            "production_cost": str(next_cost),
            "reorder_level": next_reorder,
        }

        cursor.execute(
            """
            UPDATE products
            SET name = %s,
                category = %s,
                size_variant = %s,
                color_variant = %s,
                unit_price = %s,
                production_cost = %s,
                reorder_level = %s,
                lead_time_days = %s,
                description = %s,
                updated_by = %s
            WHERE id = %s
            """,
            (
                clean_name,
                clean_category,
                (size_variant or "").strip() or None,
                (color_variant or "").strip() or None,
                next_price,
                next_cost,
                next_reorder,
                next_lead,
                (description or "").strip() or None,
                actor_pk,
                product_id,
            ),
        )
        log_action(
            "UPDATE",
            "products",
            product_id,
            f"Updated product '{existing['sku']}'",
            old_values=old_values,
            new_values=new_values,
            actor=actor,
            cursor=cursor,
        )

    return get_product(product_id) or {"id": product_id, "sku": existing["sku"]}


def record_product_stock_movement(
    product_id: int,
    *,
    delta: int,
    reason: str,
    actor: Any = None,
) -> dict[str, Any]:
    """Adjust finished-product inventory for production output (+delta) or dispatch (-delta)."""
    actor_pk, _, _ = require_actor_role(
        actor, ROLES_ALL_STAFF, "record product stock movement"
    )
    if delta == 0:
        raise ValueError("Stock movement delta cannot be zero.")
    clean_reason = (reason or "").strip()
    if len(clean_reason) < 3:
        raise ValueError("A reason (at least 3 characters) is required for stock movements.")

    with db_transaction() as cursor:
        cursor.execute(
            "SELECT id, sku, current_stock FROM products WHERE id = %s FOR UPDATE",
            (product_id,),
        )
        prod = cursor.fetchone()
        if not prod:
            raise LookupError(f"Product #{product_id} not found.")

        old_stock = int(prod["current_stock"])
        new_stock = old_stock + int(delta)
        if new_stock < 0:
            raise ValueError(
                f"Insufficient stock for '{prod['sku']}': available {old_stock}, requested {abs(delta)}."
            )

        cursor.execute(
            "UPDATE products SET current_stock = %s, updated_by = %s WHERE id = %s",
            (new_stock, actor_pk, product_id),
        )
        log_action(
            "UPDATE",
            "products",
            product_id,
            f"Product '{prod['sku']}' stock movement ({delta:+d}): {clean_reason}",
            old_values={"current_stock": old_stock},
            new_values={"current_stock": new_stock, "delta": delta, "reason": clean_reason},
            actor=actor,
            cursor=cursor,
        )
    return get_product(product_id) or {"id": product_id, "current_stock": new_stock}


# ---------------------------------------------------------------------------
# Raw Materials (Fabrics, Trims, Threads & Packaging) CRUD
# ---------------------------------------------------------------------------


def list_raw_materials(
    *,
    include_inactive: bool = False,
    category: str | None = None,
    supplier_id: int | None = None,
    search: str | None = None,
    low_stock_only: bool = False,
    actor: Any = None,
) -> list[dict[str, Any]]:
    """Return raw materials joined with preferred supplier details."""
    if actor is not None:
        require_actor_role(actor, ROLES_ALL_STAFF, "view raw materials")

    conditions: list[str] = []
    params: list[Any] = []

    if not include_inactive:
        conditions.append("rm.is_active = 1")
    if category and category.strip():
        conditions.append("rm.category = %s")
        params.append(category.strip().lower())
    if supplier_id is not None:
        conditions.append("rm.preferred_supplier_id = %s")
        params.append(int(supplier_id))
    if low_stock_only:
        conditions.append("rm.current_stock <= rm.reorder_level")
    if search and search.strip():
        term = f"%{search.strip()}%"
        conditions.append(
            "(rm.material_code LIKE %s OR rm.name LIKE %s OR rm.color_finish LIKE %s)"
        )
        params.extend([term, term, term])

    where_sql = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    return fetch_all(
        f"""
        SELECT rm.id, rm.material_code, rm.name, rm.category, rm.color_finish,
               rm.unit_of_measure, rm.current_stock, rm.reorder_level, rm.unit_cost,
               rm.preferred_supplier_id, rm.storage_location, rm.is_active,
               (rm.current_stock <= rm.reorder_level) AS is_low_stock,
               s.supplier_code, s.name AS supplier_name, s.lead_time_days,
               rm.updated_at
        FROM raw_materials rm
        LEFT JOIN suppliers s ON s.id = rm.preferred_supplier_id
        {where_sql}
        ORDER BY rm.is_active DESC, is_low_stock DESC, rm.material_code ASC
        """,
        tuple(params),
    )


def get_raw_material(material_id: int, *, actor: Any = None) -> dict[str, Any] | None:
    """Fetch a single raw material record by primary key."""
    if actor is not None:
        require_actor_role(actor, ROLES_ALL_STAFF, "view raw material")
    return fetch_one(
        """
        SELECT rm.id, rm.material_code, rm.name, rm.category, rm.color_finish,
               rm.unit_of_measure, rm.current_stock, rm.reorder_level, rm.unit_cost,
               rm.preferred_supplier_id, rm.storage_location, rm.is_active,
               s.supplier_code, s.name AS supplier_name,
               rm.created_at, rm.updated_at
        FROM raw_materials rm
        LEFT JOIN suppliers s ON s.id = rm.preferred_supplier_id
        WHERE rm.id = %s
        LIMIT 1
        """,
        (material_id,),
    )


def create_raw_material(
    *,
    material_code: str,
    name: str,
    category: str = "fabric",
    color_finish: str | None = None,
    unit_of_measure: str = "meters",
    current_stock: Any = "0.000",
    reorder_level: Any = None,
    unit_cost: Any = "0.00",
    preferred_supplier_id: int | None = None,
    storage_location: str | None = None,
    actor: Any = None,
) -> dict[str, Any]:
    """Create a raw material / fabric / trim SKU (``admin`` or ``manager``)."""
    actor_pk, _, _ = require_actor_role(actor, ROLES_MANAGER_ADMIN, "create raw material")

    clean_code = (material_code or "").strip().upper()
    clean_name = (name or "").strip()
    clean_category = (category or "fabric").strip().lower()
    clean_uom = (unit_of_measure or "meters").strip().lower()

    if not CODE_IDENTIFIER_RE.match(clean_code):
        raise ValueError("Material code must be 2–40 alphanumeric/._- characters.")
    if not clean_name:
        raise ValueError("Material name is required.")
    if clean_category not in VALID_MATERIAL_CATEGORIES:
        raise ValueError(f"Invalid material category '{clean_category}'.")
    if clean_uom not in VALID_UNITS_OF_MEASURE:
        raise ValueError(f"Invalid unit of measure '{clean_uom}'.")

    stock_dec = parse_nonneg_decimal(current_stock, "Initial stock", scale="0.001")
    cost_dec = parse_nonneg_decimal(unit_cost, "Unit cost", scale="0.01")
    if reorder_level is None or str(reorder_level).strip() == "":
        default_thresh = _get_default_threshold(
            "global_material_low_stock_threshold", "LOW_STOCK_DEFAULT_THRESHOLD", "25.000"
        )
        reorder_dec = parse_nonneg_decimal(default_thresh, "Reorder level", scale="0.001")
    else:
        reorder_dec = parse_nonneg_decimal(reorder_level, "Reorder level", scale="0.001")

    try:
        with db_transaction() as cursor:
            cursor.execute(
                "SELECT id FROM raw_materials WHERE material_code = %s LIMIT 1",
                (clean_code,),
            )
            if cursor.fetchone():
                raise ValueError(f"Material code '{clean_code}' already exists.")

            if preferred_supplier_id is not None:
                cursor.execute(
                    "SELECT id FROM suppliers WHERE id = %s LIMIT 1",
                    (int(preferred_supplier_id),),
                )
                if not cursor.fetchone():
                    raise LookupError(f"Preferred supplier #{preferred_supplier_id} not found.")

            cursor.execute(
                """
                INSERT INTO raw_materials (
                    material_code, name, category, color_finish, unit_of_measure,
                    current_stock, reorder_level, unit_cost, preferred_supplier_id,
                    storage_location, is_active, created_by, updated_by
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 1, %s, %s)
                """,
                (
                    clean_code,
                    clean_name,
                    clean_category,
                    (color_finish or "").strip() or None,
                    clean_uom,
                    stock_dec,
                    reorder_dec,
                    cost_dec,
                    int(preferred_supplier_id) if preferred_supplier_id is not None else None,
                    (storage_location or "").strip() or None,
                    actor_pk,
                    actor_pk,
                ),
            )
            new_id = int(cursor.lastrowid)
            log_action(
                "CREATE",
                "raw_materials",
                new_id,
                f"Created raw material '{clean_code}' ({clean_name})",
                new_values={
                    "material_code": clean_code,
                    "name": clean_name,
                    "category": clean_category,
                    "unit_of_measure": clean_uom,
                    "current_stock": str(stock_dec),
                    "reorder_level": str(reorder_dec),
                },
                actor=actor,
                cursor=cursor,
            )
    except IntegrityError as exc:
        raise ValueError(f"Material code '{clean_code}' conflicts with an existing record.") from exc

    return get_raw_material(new_id) or {"id": new_id, "material_code": clean_code}


def update_raw_material(
    material_id: int,
    *,
    name: str,
    category: str = "fabric",
    color_finish: str | None = None,
    unit_of_measure: str = "meters",
    reorder_level: Any = None,
    unit_cost: Any = None,
    preferred_supplier_id: int | None = None,
    storage_location: str | None = None,
    actor: Any = None,
) -> dict[str, Any]:
    """Update raw material attributes (unit cost changes require ``admin``)."""
    actor_pk, _, actor_role = require_actor_role(
        actor, ROLES_MANAGER_ADMIN, "update raw material"
    )

    clean_name = (name or "").strip()
    clean_category = (category or "fabric").strip().lower()
    clean_uom = (unit_of_measure or "meters").strip().lower()

    if not clean_name:
        raise ValueError("Material name is required.")
    if clean_category not in VALID_MATERIAL_CATEGORIES:
        raise ValueError(f"Invalid material category '{clean_category}'.")
    if clean_uom not in VALID_UNITS_OF_MEASURE:
        raise ValueError(f"Invalid unit of measure '{clean_uom}'.")

    with db_transaction() as cursor:
        cursor.execute(
            """
            SELECT id, material_code, name, category, unit_of_measure,
                   reorder_level, unit_cost, preferred_supplier_id, storage_location
            FROM raw_materials WHERE id = %s LIMIT 1
            """,
            (material_id,),
        )
        existing = cursor.fetchone()
        if not existing:
            raise LookupError(f"Raw material #{material_id} not found.")

        next_cost = (
            parse_nonneg_decimal(unit_cost, "Unit cost", scale="0.01")
            if unit_cost is not None and str(unit_cost).strip() != ""
            else Decimal(str(existing["unit_cost"]))
        )
        if next_cost != Decimal(str(existing["unit_cost"])) and actor_role != "admin":
            raise PermissionError("Only administrators can override raw material unit costs.")

        next_reorder = (
            parse_nonneg_decimal(reorder_level, "Reorder level", scale="0.001")
            if reorder_level is not None and str(reorder_level).strip() != ""
            else Decimal(str(existing["reorder_level"]))
        )

        if preferred_supplier_id is not None:
            cursor.execute(
                "SELECT id FROM suppliers WHERE id = %s LIMIT 1",
                (int(preferred_supplier_id),),
            )
            if not cursor.fetchone():
                raise LookupError(f"Preferred supplier #{preferred_supplier_id} not found.")

        old_values = {
            "name": existing["name"],
            "category": existing["category"],
            "unit_of_measure": existing["unit_of_measure"],
            "unit_cost": str(existing["unit_cost"]),
            "reorder_level": str(existing["reorder_level"]),
        }
        new_values = {
            "name": clean_name,
            "category": clean_category,
            "unit_of_measure": clean_uom,
            "unit_cost": str(next_cost),
            "reorder_level": str(next_reorder),
        }

        cursor.execute(
            """
            UPDATE raw_materials
            SET name = %s,
                category = %s,
                color_finish = %s,
                unit_of_measure = %s,
                reorder_level = %s,
                unit_cost = %s,
                preferred_supplier_id = %s,
                storage_location = %s,
                updated_by = %s
            WHERE id = %s
            """,
            (
                clean_name,
                clean_category,
                (color_finish or "").strip() or None,
                clean_uom,
                next_reorder,
                next_cost,
                int(preferred_supplier_id) if preferred_supplier_id is not None else None,
                (storage_location or "").strip() or None,
                actor_pk,
                material_id,
            ),
        )
        log_action(
            "UPDATE",
            "raw_materials",
            material_id,
            f"Updated raw material '{existing['material_code']}'",
            old_values=old_values,
            new_values=new_values,
            actor=actor,
            cursor=cursor,
        )

    return get_raw_material(material_id) or {"id": material_id, "material_code": existing["material_code"]}


def consume_raw_material(
    material_id: int,
    *,
    quantity: Any,
    reason: str,
    actor: Any = None,
) -> dict[str, Any]:
    """Record routine workshop/cutting consumption of a raw material."""
    actor_pk, _, _ = require_actor_role(actor, ROLES_ALL_STAFF, "consume raw material")
    qty_dec = parse_positive_decimal(quantity, "Consumed quantity", scale="0.001")
    clean_reason = (reason or "").strip()
    if len(clean_reason) < 3:
        raise ValueError("A consumption reason (at least 3 characters) is required.")

    with db_transaction() as cursor:
        cursor.execute(
            """
            SELECT id, material_code, unit_of_measure, current_stock
            FROM raw_materials
            WHERE id = %s
            FOR UPDATE
            """,
            (material_id,),
        )
        mat = cursor.fetchone()
        if not mat:
            raise LookupError(f"Raw material #{material_id} not found.")

        old_stock = Decimal(str(mat["current_stock"]))
        if old_stock < qty_dec:
            raise ValueError(
                f"Insufficient stock for '{mat['material_code']}': "
                f"available {old_stock} {mat['unit_of_measure']}, requested {qty_dec}."
            )

        new_stock = (old_stock - qty_dec).quantize(Decimal("0.001"))
        cursor.execute(
            "UPDATE raw_materials SET current_stock = %s, updated_by = %s WHERE id = %s",
            (new_stock, actor_pk, material_id),
        )
        log_action(
            "UPDATE",
            "raw_materials",
            material_id,
            f"Consumed {qty_dec} {mat['unit_of_measure']} of '{mat['material_code']}': {clean_reason}",
            old_values={"current_stock": str(old_stock)},
            new_values={
                "current_stock": str(new_stock),
                "consumed": str(qty_dec),
                "reason": clean_reason,
            },
            actor=actor,
            cursor=cursor,
        )

    return get_raw_material(material_id) or {"id": material_id, "current_stock": new_stock}


# ---------------------------------------------------------------------------
# Bill of Materials (BOM) Recipe Management
# ---------------------------------------------------------------------------


def get_product_bom(product_id: int, *, actor: Any = None) -> list[dict[str, Any]]:
    """Return the Bill of Materials entries for a finished product."""
    if actor is not None:
        require_actor_role(actor, ROLES_ALL_STAFF, "view bill of materials")
    return fetch_all(
        """
        SELECT bom.id, bom.product_id, bom.raw_material_id,
               bom.quantity_per_unit, bom.wastage_pct, bom.effective_quantity_per_unit,
               bom.notes,
               rm.material_code, rm.name AS material_name, rm.category AS material_category,
               rm.unit_of_measure, rm.current_stock, rm.reorder_level, rm.unit_cost
        FROM bill_of_materials bom
        INNER JOIN raw_materials rm ON rm.id = bom.raw_material_id
        WHERE bom.product_id = %s
        ORDER BY rm.category ASC, rm.material_code ASC
        """,
        (product_id,),
    )


def upsert_bom_item(
    *,
    product_id: int,
    raw_material_id: int,
    quantity_per_unit: Any,
    wastage_pct: Any = "0.00",
    notes: str | None = None,
    actor: Any = None,
) -> dict[str, Any]:
    """Create or update a BOM material requirement for a product."""
    actor_pk, _, _ = require_actor_role(actor, ROLES_MANAGER_ADMIN, "manage bill of materials")

    qty_dec = parse_positive_decimal(quantity_per_unit, "Quantity per unit", scale="0.0001")
    waste_dec = parse_nonneg_decimal(wastage_pct, "Wastage percentage", scale="0.01")
    if waste_dec > Decimal("100.00"):
        raise ValueError("Wastage percentage cannot exceed 100%.")

    with db_transaction() as cursor:
        cursor.execute("SELECT id, sku FROM products WHERE id = %s LIMIT 1", (product_id,))
        prod = cursor.fetchone()
        if not prod:
            raise LookupError(f"Product #{product_id} not found.")

        cursor.execute(
            "SELECT id, material_code FROM raw_materials WHERE id = %s LIMIT 1",
            (raw_material_id,),
        )
        mat = cursor.fetchone()
        if not mat:
            raise LookupError(f"Raw material #{raw_material_id} not found.")

        cursor.execute(
            """
            SELECT id, quantity_per_unit, wastage_pct, notes
            FROM bill_of_materials
            WHERE product_id = %s AND raw_material_id = %s
            LIMIT 1
            """,
            (product_id, raw_material_id),
        )
        existing = cursor.fetchone()

        if existing is None:
            cursor.execute(
                """
                INSERT INTO bill_of_materials (
                    product_id, raw_material_id, quantity_per_unit, wastage_pct,
                    notes, created_by, updated_by
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    product_id,
                    raw_material_id,
                    qty_dec,
                    waste_dec,
                    (notes or "").strip() or None,
                    actor_pk,
                    actor_pk,
                ),
            )
            bom_id = int(cursor.lastrowid)
            log_action(
                "CREATE",
                "bill_of_materials",
                bom_id,
                f"Added '{mat['material_code']}' to BOM for '{prod['sku']}'",
                new_values={
                    "product_sku": prod["sku"],
                    "material_code": mat["material_code"],
                    "quantity_per_unit": str(qty_dec),
                    "wastage_pct": str(waste_dec),
                },
                actor=actor,
                cursor=cursor,
            )
        else:
            bom_id = int(existing["id"])
            cursor.execute(
                """
                UPDATE bill_of_materials
                SET quantity_per_unit = %s,
                    wastage_pct = %s,
                    notes = %s,
                    updated_by = %s
                WHERE id = %s
                """,
                (
                    qty_dec,
                    waste_dec,
                    (notes or "").strip() or None,
                    actor_pk,
                    bom_id,
                ),
            )
            log_action(
                "UPDATE",
                "bill_of_materials",
                bom_id,
                f"Updated BOM '{mat['material_code']}' for '{prod['sku']}'",
                old_values={
                    "quantity_per_unit": str(existing["quantity_per_unit"]),
                    "wastage_pct": str(existing["wastage_pct"]),
                },
                new_values={
                    "quantity_per_unit": str(qty_dec),
                    "wastage_pct": str(waste_dec),
                },
                actor=actor,
                cursor=cursor,
            )

    return fetch_one(
        """
        SELECT id, product_id, raw_material_id, quantity_per_unit,
               wastage_pct, effective_quantity_per_unit, notes
        FROM bill_of_materials WHERE id = %s LIMIT 1
        """,
        (bom_id,),
    ) or {"id": bom_id}


def remove_bom_item(bom_id: int, *, actor: Any = None) -> bool:
    """Remove a BOM line item (``admin`` or ``manager``)."""
    require_actor_role(actor, ROLES_MANAGER_ADMIN, "remove BOM item")

    with db_transaction() as cursor:
        cursor.execute(
            """
            SELECT bom.id, bom.product_id, bom.raw_material_id, bom.quantity_per_unit,
                   p.sku, rm.material_code
            FROM bill_of_materials bom
            INNER JOIN products p ON p.id = bom.product_id
            INNER JOIN raw_materials rm ON rm.id = bom.raw_material_id
            WHERE bom.id = %s
            LIMIT 1
            """,
            (bom_id,),
        )
        row = cursor.fetchone()
        if not row:
            raise LookupError(f"BOM entry #{bom_id} not found.")

        cursor.execute("DELETE FROM bill_of_materials WHERE id = %s", (bom_id,))
        log_action(
            "DELETE",
            "bill_of_materials",
            bom_id,
            f"Removed '{row['material_code']}' from BOM for '{row['sku']}'",
            old_values={
                "product_sku": row["sku"],
                "material_code": row["material_code"],
                "quantity_per_unit": str(row["quantity_per_unit"]),
            },
            actor=actor,
            cursor=cursor,
        )
    return True
