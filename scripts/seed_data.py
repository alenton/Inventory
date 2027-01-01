"""Realistic Multi-User & 18-Month Seasonal Seed Data Generator.

Uses Pandas and NumPy to populate realistic textile/apparel inventory,
suppliers, Bill of Materials (BOM) mappings, purchase orders, deadline-driven
customer orders, 18 months of seasonal sales history, and sample Manager/Staff
accounts with Werkzeug-hashed passwords.

Usage:
    python scripts/seed_data.py
    python scripts/seed_data.py --dry-run
    python scripts/seed_data.py --reset
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from decimal import Decimal
import json
import logging
import os
from pathlib import Path
import sys
from typing import Any

# Ensure repository root is importable when invoked as `python scripts/seed_data.py`.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

from app.db import (  # noqa: E402
    DatabaseConfig,
    DatabaseError,
    close_pool,
    db_transaction,
    init_pool,
    load_environment,
)

LOGGER = logging.getLogger("seed_data")
DEFAULT_MONTHS = 18
RNG_SEED = 42


@dataclass(frozen=True)
class SampleUserSpec:
    """Definition for seeded sample manager/staff accounts."""

    user_id: str
    full_name: str
    email: str
    role: str
    password: str


def get_sample_users() -> list[SampleUserSpec]:
    """Return sample non-admin accounts, allowing env password overrides."""
    mgr_password = os.getenv("SEED_MANAGER_PASSWORD") or "Manager@1234"
    staff_password = os.getenv("SEED_STAFF_PASSWORD") or "Staff@1234"
    return [
        SampleUserSpec(
            user_id="mgr_ops",
            full_name="Priya Nair",
            email="priya.nair@inventory.local",
            role="manager",
            password=mgr_password,
        ),
        SampleUserSpec(
            user_id="staff_cut",
            full_name="Arjun Mehta",
            email="arjun.mehta@inventory.local",
            role="staff",
            password=staff_password,
        ),
        SampleUserSpec(
            user_id="staff_inv",
            full_name="Elena Cruz",
            email="elena.cruz@inventory.local",
            role="staff",
            password=staff_password,
        ),
    ]


SUPPLIERS_DATA: list[dict[str, Any]] = [
    {
        "supplier_code": "SUP-TEX01",
        "name": "LoomCraft Textiles Mill",
        "contact_person": "Rohan Deshmukh",
        "phone": "+91-98201-44110",
        "email": "orders@loomcraftmill.example",
        "address": "Plot 18, Textile Park, Surat",
        "lead_time_days": 5,
        "notes": "Primary organic cotton, jersey, and denim mill.",
    },
    {
        "supplier_code": "SUP-SLK02",
        "name": "Heritage Silk & Weave Co.",
        "contact_person": "Meera Kulkarni",
        "phone": "+91-98450-77219",
        "email": "supply@heritagesilk.example",
        "address": "42 Weaver Colony, Bengaluru",
        "lead_time_days": 10,
        "notes": "Mulberry silk blends and Belgian washed linen supplier.",
    },
    {
        "supplier_code": "SUP-TRM03",
        "name": "Metro Trims & Fasteners",
        "contact_person": "Vikram Sethi",
        "phone": "+91-98112-30988",
        "email": "sales@metrotrims.example",
        "address": "115 Garment Hub, Ludhiana",
        "lead_time_days": 4,
        "notes": "Brass buttons, concealed zippers, core threads, and woven labels.",
    },
    {
        "supplier_code": "SUP-PKG04",
        "name": "EcoPack Apparel Boxes",
        "contact_person": "Neha Kapoor",
        "phone": "+91-98710-65021",
        "email": "dispatch@ecopackboxes.example",
        "address": "Sector 63, Noida",
        "lead_time_days": 3,
        "notes": "Recycled kraft gift boxes and garment packaging sleeves.",
    },
]

RAW_MATERIALS_DATA: list[dict[str, Any]] = [
    {
        "material_code": "FAB-COT-IND",
        "name": "Organic Cotton Twill",
        "category": "fabric",
        "color_finish": "Indigo Dye",
        "unit_of_measure": "meters",
        "current_stock": Decimal("42.500"),
        "reorder_level": Decimal("50.000"),
        "unit_cost": Decimal("210.00"),
        "supplier_code": "SUP-TEX01",
        "storage_location": "Rack A-1",
    },
    {
        "material_code": "FAB-LIN-NAT",
        "name": "Washed Belgian Linen",
        "category": "fabric",
        "color_finish": "Natural Oat",
        "unit_of_measure": "meters",
        "current_stock": Decimal("135.000"),
        "reorder_level": Decimal("40.000"),
        "unit_cost": Decimal("340.00"),
        "supplier_code": "SUP-SLK02",
        "storage_location": "Rack A-2",
    },
    {
        "material_code": "FAB-SLK-MRN",
        "name": "Mulberry Silk Blend",
        "category": "fabric",
        "color_finish": "Deep Maroon",
        "unit_of_measure": "meters",
        "current_stock": Decimal("14.250"),
        "reorder_level": Decimal("25.000"),
        "unit_cost": Decimal("620.00"),
        "supplier_code": "SUP-SLK02",
        "storage_location": "Vault B-1",
    },
    {
        "material_code": "FAB-DEN-RAW",
        "name": "12oz Selvedge Denim",
        "category": "fabric",
        "color_finish": "Raw Slate",
        "unit_of_measure": "meters",
        "current_stock": Decimal("96.000"),
        "reorder_level": Decimal("35.000"),
        "unit_cost": Decimal("390.00"),
        "supplier_code": "SUP-TEX01",
        "storage_location": "Rack A-4",
    },
    {
        "material_code": "FAB-JER-BLK",
        "name": "Combed Cotton Jersey 180GSM",
        "category": "fabric",
        "color_finish": "Charcoal Black",
        "unit_of_measure": "kg",
        "current_stock": Decimal("68.500"),
        "reorder_level": Decimal("20.000"),
        "unit_cost": Decimal("480.00"),
        "supplier_code": "SUP-TEX01",
        "storage_location": "Rack C-1",
    },
    {
        "material_code": "TRM-BTN-BRS",
        "name": "Antique Brass Shank Buttons 18mm",
        "category": "trim",
        "color_finish": "Brushed Brass",
        "unit_of_measure": "pieces",
        "current_stock": Decimal("180.000"),
        "reorder_level": Decimal("300.000"),
        "unit_cost": Decimal("8.50"),
        "supplier_code": "SUP-TRM03",
        "storage_location": "Bin T-04",
    },
    {
        "material_code": "TRM-ZIP-YKK",
        "name": "Concealed Nylon Zippers 22in",
        "category": "trim",
        "color_finish": "Matte Maroon",
        "unit_of_measure": "pieces",
        "current_stock": Decimal("420.000"),
        "reorder_level": Decimal("150.000"),
        "unit_cost": Decimal("22.00"),
        "supplier_code": "SUP-TRM03",
        "storage_location": "Bin T-07",
    },
    {
        "material_code": "THR-PLY-001",
        "name": "High-Tenacity Polyester Core Thread",
        "category": "thread",
        "color_finish": "Multi-Tone Cone",
        "unit_of_measure": "spools",
        "current_stock": Decimal("24.000"),
        "reorder_level": Decimal("30.000"),
        "unit_cost": Decimal("55.00"),
        "supplier_code": "SUP-TRM03",
        "storage_location": "Bin S-02",
    },
    {
        "material_code": "ACC-LBL-WVN",
        "name": "Woven Brand Neck Labels",
        "category": "accessory",
        "color_finish": "Ivory/Navy",
        "unit_of_measure": "pieces",
        "current_stock": Decimal("950.000"),
        "reorder_level": Decimal("250.000"),
        "unit_cost": Decimal("4.00"),
        "supplier_code": "SUP-TRM03",
        "storage_location": "Bin L-01",
    },
    {
        "material_code": "PKG-BOX-KRF",
        "name": "Kraft Apparel Gift Boxes (Medium)",
        "category": "packaging",
        "color_finish": "Natural Kraft",
        "unit_of_measure": "pieces",
        "current_stock": Decimal("210.000"),
        "reorder_level": Decimal("100.000"),
        "unit_cost": Decimal("32.00"),
        "supplier_code": "SUP-PKG04",
        "storage_location": "Bay P-02",
    },
]

PRODUCTS_DATA: list[dict[str, Any]] = [
    {
        "sku": "PRD-SHRT-IND-M",
        "name": "Indigo Cotton Mandarin Shirt",
        "category": "Shirts",
        "size_variant": "M",
        "color_variant": "Indigo",
        "unit_price": Decimal("1490.00"),
        "production_cost": Decimal("640.00"),
        "current_stock": 6,
        "reorder_level": 15,
        "lead_time_days": 3,
        "description": "Tailored breathable organic cotton twill shirt with mandarin collar.",
        "forecast_profile": {"base_daily": 2.4, "trend": 0.25, "amp": 0.30, "phase_day": 75},
    },
    {
        "sku": "PRD-SHRT-IND-L",
        "name": "Indigo Cotton Mandarin Shirt",
        "category": "Shirts",
        "size_variant": "L",
        "color_variant": "Indigo",
        "unit_price": Decimal("1490.00"),
        "production_cost": Decimal("655.00"),
        "current_stock": 28,
        "reorder_level": 15,
        "lead_time_days": 3,
        "description": "Large-fit indigo organic cotton twill mandarin collar shirt.",
        "forecast_profile": {"base_daily": 2.1, "trend": 0.20, "amp": 0.28, "phase_day": 75},
    },
    {
        "sku": "PRD-KUR-LIN-M",
        "name": "Natural Linen Tailored Tunic",
        "category": "Tunics",
        "size_variant": "M",
        "color_variant": "Natural Oat",
        "unit_price": Decimal("2150.00"),
        "production_cost": Decimal("920.00"),
        "current_stock": 34,
        "reorder_level": 12,
        "lead_time_days": 4,
        "description": "Lightweight washed Belgian linen tunic ideal for warm climates.",
        "forecast_profile": {"base_daily": 1.8, "trend": 0.30, "amp": 0.45, "phase_day": 55},
    },
    {
        "sku": "PRD-DRS-SLK-S",
        "name": "Maroon Silk Festive Dress",
        "category": "Dresses",
        "size_variant": "S",
        "color_variant": "Deep Maroon",
        "unit_price": Decimal("3890.00"),
        "production_cost": Decimal("1680.00"),
        "current_stock": 4,
        "reorder_level": 10,
        "lead_time_days": 6,
        "description": "Evening festive A-line dress tailored in mulberry silk blend.",
        "forecast_profile": {"base_daily": 1.1, "trend": 0.18, "amp": 0.55, "phase_day": 235},
    },
    {
        "sku": "PRD-JKT-DEN-L",
        "name": "Raw Selvedge Chore Jacket",
        "category": "Outerwear",
        "size_variant": "L",
        "color_variant": "Raw Slate",
        "unit_price": Decimal("3450.00"),
        "production_cost": Decimal("1490.00"),
        "current_stock": 19,
        "reorder_level": 10,
        "lead_time_days": 5,
        "description": "Heavyweight 12oz selvedge denim utility jacket with brass shanks.",
        "forecast_profile": {"base_daily": 1.3, "trend": 0.22, "amp": 0.50, "phase_day": 265},
    },
    {
        "sku": "PRD-TEE-BLK-M",
        "name": "Charcoal Combed Crew Tee",
        "category": "Basics",
        "size_variant": "M",
        "color_variant": "Charcoal Black",
        "unit_price": Decimal("890.00"),
        "production_cost": Decimal("340.00"),
        "current_stock": 62,
        "reorder_level": 25,
        "lead_time_days": 2,
        "description": "Everyday 180GSM combed cotton jersey crew-neck tee.",
        "forecast_profile": {"base_daily": 3.6, "trend": 0.15, "amp": 0.20, "phase_day": 90},
    },
    {
        "sku": "PRD-TEE-BLK-L",
        "name": "Charcoal Combed Crew Tee",
        "category": "Basics",
        "size_variant": "L",
        "color_variant": "Charcoal Black",
        "unit_price": Decimal("890.00"),
        "production_cost": Decimal("350.00"),
        "current_stock": 9,
        "reorder_level": 25,
        "lead_time_days": 2,
        "description": "Everyday 180GSM combed cotton jersey crew-neck tee (Large).",
        "forecast_profile": {"base_daily": 3.2, "trend": 0.18, "amp": 0.20, "phase_day": 90},
    },
    {
        "sku": "PRD-TRN-LIN-L",
        "name": "Linen Relaxed Overshirt",
        "category": "Shirts",
        "size_variant": "L",
        "color_variant": "Natural Oat",
        "unit_price": Decimal("2350.00"),
        "production_cost": Decimal("980.00"),
        "current_stock": 22,
        "reorder_level": 12,
        "lead_time_days": 4,
        "description": "Structured relaxed-fit Belgian linen overshirt with brass buttons.",
        "forecast_profile": {"base_daily": 1.6, "trend": 0.24, "amp": 0.35, "phase_day": 65},
    },
]

# (product_sku, material_code, quantity_per_unit, wastage_pct, notes)
BOM_MAPPINGS: list[tuple[str, str, Decimal, Decimal, str]] = [
    ("PRD-SHRT-IND-M", "FAB-COT-IND", Decimal("1.7500"), Decimal("6.00"), "Main body & collar"),
    ("PRD-SHRT-IND-M", "TRM-BTN-BRS", Decimal("7.0000"), Decimal("2.00"), "Front placket & cuffs"),
    ("PRD-SHRT-IND-M", "THR-PLY-001", Decimal("0.1200"), Decimal("3.00"), "Topstitching"),
    ("PRD-SHRT-IND-M", "ACC-LBL-WVN", Decimal("1.0000"), Decimal("1.00"), "Neck label"),
    ("PRD-SHRT-IND-M", "PKG-BOX-KRF", Decimal("1.0000"), Decimal("0.00"), "Retail box"),
    ("PRD-SHRT-IND-L", "FAB-COT-IND", Decimal("1.9000"), Decimal("6.00"), "Main body & collar"),
    ("PRD-SHRT-IND-L", "TRM-BTN-BRS", Decimal("7.0000"), Decimal("2.00"), "Front placket & cuffs"),
    ("PRD-SHRT-IND-L", "THR-PLY-001", Decimal("0.1300"), Decimal("3.00"), "Topstitching"),
    ("PRD-SHRT-IND-L", "ACC-LBL-WVN", Decimal("1.0000"), Decimal("1.00"), "Neck label"),
    ("PRD-SHRT-IND-L", "PKG-BOX-KRF", Decimal("1.0000"), Decimal("0.00"), "Retail box"),
    ("PRD-KUR-LIN-M", "FAB-LIN-NAT", Decimal("2.1000"), Decimal("7.00"), "Tunic panels & sleeves"),
    ("PRD-KUR-LIN-M", "THR-PLY-001", Decimal("0.1500"), Decimal("3.00"), "French seam stitch"),
    ("PRD-KUR-LIN-M", "ACC-LBL-WVN", Decimal("1.0000"), Decimal("1.00"), "Neck label"),
    ("PRD-KUR-LIN-M", "PKG-BOX-KRF", Decimal("1.0000"), Decimal("0.00"), "Retail box"),
    ("PRD-DRS-SLK-S", "FAB-SLK-MRN", Decimal("2.6500"), Decimal("8.00"), "Bias-cut skirt & bodice"),
    ("PRD-DRS-SLK-S", "TRM-ZIP-YKK", Decimal("1.0000"), Decimal("2.00"), "Concealed back closure"),
    ("PRD-DRS-SLK-S", "THR-PLY-001", Decimal("0.1800"), Decimal("4.00"), "Fine lockstitch"),
    ("PRD-DRS-SLK-S", "ACC-LBL-WVN", Decimal("1.0000"), Decimal("1.00"), "Neck label"),
    ("PRD-DRS-SLK-S", "PKG-BOX-KRF", Decimal("1.0000"), Decimal("0.00"), "Gift box"),
    ("PRD-JKT-DEN-L", "FAB-DEN-RAW", Decimal("2.3500"), Decimal("6.50"), "Shell & patch pockets"),
    ("PRD-JKT-DEN-L", "TRM-BTN-BRS", Decimal("6.0000"), Decimal("2.00"), "Front shank fasteners"),
    ("PRD-JKT-DEN-L", "THR-PLY-001", Decimal("0.2500"), Decimal("4.00"), "Heavy double-needle"),
    ("PRD-JKT-DEN-L", "ACC-LBL-WVN", Decimal("1.0000"), Decimal("1.00"), "Neck label"),
    ("PRD-JKT-DEN-L", "PKG-BOX-KRF", Decimal("1.0000"), Decimal("0.00"), "Outerwear box"),
    ("PRD-TEE-BLK-M", "FAB-JER-BLK", Decimal("0.3200"), Decimal("5.00"), "Tubular jersey cut"),
    ("PRD-TEE-BLK-M", "THR-PLY-001", Decimal("0.0800"), Decimal("2.00"), "Overlock seam"),
    ("PRD-TEE-BLK-M", "ACC-LBL-WVN", Decimal("1.0000"), Decimal("1.00"), "Neck label"),
    ("PRD-TEE-BLK-L", "FAB-JER-BLK", Decimal("0.3600"), Decimal("5.00"), "Tubular jersey cut"),
    ("PRD-TEE-BLK-L", "THR-PLY-001", Decimal("0.0900"), Decimal("2.00"), "Overlock seam"),
    ("PRD-TEE-BLK-L", "ACC-LBL-WVN", Decimal("1.0000"), Decimal("1.00"), "Neck label"),
    ("PRD-TRN-LIN-L", "FAB-LIN-NAT", Decimal("2.0500"), Decimal("6.00"), "Overshirt body"),
    ("PRD-TRN-LIN-L", "TRM-BTN-BRS", Decimal("6.0000"), Decimal("2.00"), "Horn/brass closure"),
    ("PRD-TRN-LIN-L", "THR-PLY-001", Decimal("0.1400"), Decimal("3.00"), "Seam stitching"),
    ("PRD-TRN-LIN-L", "ACC-LBL-WVN", Decimal("1.0000"), Decimal("1.00"), "Neck label"),
]


def build_seasonal_sales_dataframe(
    months: int = DEFAULT_MONTHS,
    *,
    reference_date: date | None = None,
    seed: int = RNG_SEED,
) -> pd.DataFrame:
    """Generate 18 months of daily seasonal SKU sales via Pandas and NumPy."""
    today = reference_date or date.today()
    end_dt = pd.Timestamp(today - timedelta(days=1))
    start_dt = end_dt - pd.DateOffset(months=months)
    date_index = pd.date_range(start=start_dt, end=end_dt, freq="D")

    rng = np.random.default_rng(seed)
    n_days = len(date_index)
    t_norm = np.linspace(0.0, 1.0, n_days)
    day_of_year = date_index.dayofyear.to_numpy(dtype=float)
    day_of_week = date_index.dayofweek.to_numpy(dtype=int)

    # Weekend retail/online lift (Fri=4, Sat=5, Sun=6).
    weekly_mult = np.where(day_of_week >= 4, 1.25, 0.90)
    channels = np.array(["direct", "wholesale", "retail", "online"])
    channel_probs = np.array([0.22, 0.18, 0.35, 0.25])

    frames: list[pd.DataFrame] = []
    for product in PRODUCTS_DATA:
        prof = product["forecast_profile"]
        seasonal_wave = 1.0 + prof["amp"] * np.sin(
            2.0 * np.pi * (day_of_year - prof["phase_day"]) / 365.25
        )
        trend_wave = 1.0 + prof["trend"] * t_norm
        expected_lambda = np.maximum(
            0.15, prof["base_daily"] * seasonal_wave * trend_wave * weekly_mult
        )
        quantities = rng.poisson(lam=expected_lambda)

        non_zero_mask = quantities > 0
        if not np.any(non_zero_mask):
            continue

        active_dates = date_index[non_zero_mask].date
        active_qty = quantities[non_zero_mask].astype(int)
        base_price = float(product["unit_price"])

        # Slight promotional/channel price variance (+/- 4%) rounded cleanly.
        price_factors = rng.uniform(0.96, 1.02, size=len(active_qty))
        active_prices = np.round(base_price * price_factors, 2)
        active_channels = rng.choice(channels, size=len(active_qty), p=channel_probs)

        frames.append(
            pd.DataFrame(
                {
                    "sku": product["sku"],
                    "sale_date": active_dates,
                    "quantity_sold": active_qty,
                    "unit_price": active_prices,
                    "sales_channel": active_channels,
                }
            )
        )

    sales_df = pd.concat(frames, ignore_index=True)
    sales_df.sort_values(["sale_date", "sku"], inplace=True, ignore_index=True)
    return sales_df


def build_purchase_orders_data(today: date) -> list[dict[str, Any]]:
    """Create realistic supplier replenishment purchase orders."""
    return [
        {
            "po_number": "PO-2027-001",
            "supplier_code": "SUP-TEX01",
            "material_code": "FAB-COT-IND",
            "quantity_ordered": Decimal("180.000"),
            "quantity_received": Decimal("0.000"),
            "unit_cost": Decimal("210.00"),
            "order_date": today - timedelta(days=2),
            "expected_delivery_date": today + timedelta(days=3),
            "received_date": None,
            "status": "ordered",
            "notes": "Urgent replenishment for low Indigo Cotton Twill stock.",
        },
        {
            "po_number": "PO-2027-002",
            "supplier_code": "SUP-SLK02",
            "material_code": "FAB-SLK-MRN",
            "quantity_ordered": Decimal("60.000"),
            "quantity_received": Decimal("20.000"),
            "unit_cost": Decimal("620.00"),
            "order_date": today - timedelta(days=6),
            "expected_delivery_date": today + timedelta(days=4),
            "received_date": None,
            "status": "partially_received",
            "notes": "First silk roll delivered; balance in transit.",
        },
        {
            "po_number": "PO-2027-003",
            "supplier_code": "SUP-TRM03",
            "material_code": "TRM-BTN-BRS",
            "quantity_ordered": Decimal("1000.000"),
            "quantity_received": Decimal("0.000"),
            "unit_cost": Decimal("8.25"),
            "order_date": today - timedelta(days=1),
            "expected_delivery_date": today + timedelta(days=3),
            "received_date": None,
            "status": "ordered",
            "notes": "Restocking antique brass buttons below 300-pc threshold.",
        },
        {
            "po_number": "PO-2027-004",
            "supplier_code": "SUP-PKG04",
            "material_code": "PKG-BOX-KRF",
            "quantity_ordered": Decimal("300.000"),
            "quantity_received": Decimal("300.000"),
            "unit_cost": Decimal("31.50"),
            "order_date": today - timedelta(days=9),
            "expected_delivery_date": today - timedelta(days=5),
            "received_date": today - timedelta(days=5),
            "status": "received",
            "notes": "Full box shipment received and QC passed.",
        },
    ]


def build_customer_orders_data(today: date) -> list[dict[str, Any]]:
    """Create customer orders covering overdue, due-soon, scheduled, and delivered states."""
    return [
        {
            "order_number": "ORD-2027-101",
            "customer_name": "Aarav Boutique & Co.",
            "customer_phone": "+91-98101-11223",
            "customer_email": "buying@aaravboutique.example",
            "order_date": today - timedelta(days=8),
            "due_date": today - timedelta(days=2),
            "due_time": time(17, 0),
            "priority": "urgent",
            "status": "in_production",
            "bom_deducted": 1,
            "fulfilled_at": None,
            "assigned_handle": "staff_cut",
            "notes": "OVERDUE: Priority wedding capsule delivery.",
            "items": [("PRD-DRS-SLK-S", 8), ("PRD-KUR-LIN-M", 6)],
        },
        {
            "order_number": "ORD-2027-102",
            "customer_name": "Urban Loom Retail",
            "customer_phone": "+91-98220-33445",
            "customer_email": "ops@urbanloom.example",
            "order_date": today - timedelta(days=6),
            "due_date": today - timedelta(days=1),
            "due_time": time(15, 30),
            "priority": "high",
            "status": "pending",
            "bom_deducted": 0,
            "fulfilled_at": None,
            "assigned_handle": "staff_inv",
            "notes": "OVERDUE: Pending indigo fabric allocation check.",
            "items": [("PRD-SHRT-IND-M", 12), ("PRD-SHRT-IND-L", 10)],
        },
        {
            "order_number": "ORD-2027-103",
            "customer_name": "Vastra Collective",
            "customer_phone": "+91-99100-77889",
            "customer_email": "merch@vastracollective.example",
            "order_date": today - timedelta(days=5),
            "due_date": today,
            "due_time": time(18, 0),
            "priority": "urgent",
            "status": "ready",
            "bom_deducted": 1,
            "fulfilled_at": None,
            "assigned_handle": "staff_inv",
            "notes": "Due today before 18:00 courier cutoff.",
            "items": [("PRD-TEE-BLK-M", 25), ("PRD-TEE-BLK-L", 20)],
        },
        {
            "order_number": "ORD-2027-104",
            "customer_name": "Studio Kora Mumbai",
            "customer_phone": "+91-98330-55667",
            "customer_email": "orders@studiokora.example",
            "order_date": today - timedelta(days=4),
            "due_date": today + timedelta(days=1),
            "due_time": time(14, 0),
            "priority": "high",
            "status": "in_production",
            "bom_deducted": 1,
            "fulfilled_at": None,
            "assigned_handle": "staff_cut",
            "notes": "Finishing buttons and steaming.",
            "items": [("PRD-JKT-DEN-L", 10), ("PRD-TRN-LIN-L", 8)],
        },
        {
            "order_number": "ORD-2027-105",
            "customer_name": "Deccan Menswear House",
            "customer_phone": "+91-98490-88991",
            "customer_email": "procurement@deccanmens.example",
            "order_date": today - timedelta(days=3),
            "due_date": today + timedelta(days=2),
            "due_time": time(16, 0),
            "priority": "normal",
            "status": "in_production",
            "bom_deducted": 1,
            "fulfilled_at": None,
            "assigned_handle": "staff_cut",
            "notes": "Standard regional wholesale batch.",
            "items": [("PRD-SHRT-IND-L", 15), ("PRD-TRN-LIN-L", 10)],
        },
        {
            "order_number": "ORD-2027-106",
            "customer_name": "Saffron & Thread Store",
            "customer_phone": "+91-97111-22334",
            "customer_email": "store@saffronthread.example",
            "order_date": today - timedelta(days=2),
            "due_date": today + timedelta(days=5),
            "due_time": None,
            "priority": "normal",
            "status": "pending",
            "bom_deducted": 0,
            "fulfilled_at": None,
            "assigned_handle": "mgr_ops",
            "notes": "Awaiting cutting schedule assignment.",
            "items": [("PRD-KUR-LIN-M", 18), ("PRD-DRS-SLK-S", 5)],
        },
        {
            "order_number": "ORD-2027-107",
            "customer_name": "Nordic Craft Pop-Up",
            "customer_phone": "+91-98670-99001",
            "customer_email": "events@nordiccraft.example",
            "order_date": today - timedelta(days=1),
            "due_date": today + timedelta(days=9),
            "due_time": time(12, 0),
            "priority": "normal",
            "status": "pending",
            "bom_deducted": 0,
            "fulfilled_at": None,
            "assigned_handle": "staff_inv",
            "notes": "Spring trunk show assortment.",
            "items": [("PRD-TEE-BLK-M", 30), ("PRD-JKT-DEN-L", 6)],
        },
        {
            "order_number": "ORD-2027-108",
            "customer_name": "Malabar Coastal Apparel",
            "customer_phone": "+91-98950-12340",
            "customer_email": "hello@malabarapparel.example",
            "order_date": today,
            "due_date": today + timedelta(days=14),
            "due_time": None,
            "priority": "low",
            "status": "pending",
            "bom_deducted": 0,
            "fulfilled_at": None,
            "assigned_handle": "mgr_ops",
            "notes": "Advance summer restock order.",
            "items": [("PRD-KUR-LIN-M", 20), ("PRD-TRN-LIN-L", 15)],
        },
        {
            "order_number": "ORD-2027-099",
            "customer_name": "Indus Heritage Gallery",
            "customer_phone": "+91-98118-44556",
            "customer_email": "curate@indusgallery.example",
            "order_date": today - timedelta(days=18),
            "due_date": today - timedelta(days=10),
            "due_time": time(17, 0),
            "priority": "high",
            "status": "delivered",
            "bom_deducted": 1,
            "fulfilled_at": datetime.combine(today - timedelta(days=11), time(16, 20)),
            "assigned_handle": "staff_inv",
            "notes": "Delivered ahead of deadline.",
            "items": [("PRD-DRS-SLK-S", 6), ("PRD-KUR-LIN-M", 12)],
        },
        {
            "order_number": "ORD-2027-100",
            "customer_name": "Civic Basics Outlet",
            "customer_phone": "+91-98204-66778",
            "customer_email": "buyer@civicbasics.example",
            "order_date": today - timedelta(days=14),
            "due_date": today - timedelta(days=6),
            "due_time": time(18, 0),
            "priority": "normal",
            "status": "delivered",
            "bom_deducted": 1,
            "fulfilled_at": datetime.combine(today - timedelta(days=7), time(14, 45)),
            "assigned_handle": "staff_cut",
            "notes": "Completed wholesale fulfillment.",
            "items": [("PRD-TEE-BLK-M", 40), ("PRD-TEE-BLK-L", 25)],
        },
    ]


def _resolve_admin_id(cursor: Any) -> int | None:
    """Return the Super-Admin primary key if present in ``users``."""
    admin_handle = (os.getenv("ADMIN_USER_ID") or "admin").strip()
    cursor.execute("SELECT id FROM users WHERE user_id = %s LIMIT 1", (admin_handle,))
    row = cursor.fetchone()
    if row:
        return int(row["id"])
    cursor.execute("SELECT id FROM users WHERE role = 'admin' ORDER BY id ASC LIMIT 1")
    row = cursor.fetchone()
    return int(row["id"]) if row else None


def reset_domain_data(cursor: Any) -> None:
    """Clear seeded domain records in safe foreign-key order without removing admins."""
    for table in (
        "sales_history",
        "order_items",
        "customer_orders",
        "purchase_orders",
        "bill_of_materials",
        "products",
        "raw_materials",
        "suppliers",
    ):
        cursor.execute(f"DELETE FROM `{table}`")

    sample_handles = [spec.user_id for spec in get_sample_users()]
    placeholders = ", ".join(["%s"] * len(sample_handles))
    cursor.execute(
        f"DELETE FROM users WHERE user_id IN ({placeholders})",
        tuple(sample_handles),
    )
    LOGGER.info("Cleared existing domain tables and sample manager/staff accounts.")


def seed_all(months: int = DEFAULT_MONTHS, *, reset: bool = False) -> dict[str, int]:
    """Populate sample users, suppliers, materials, products, BOM, orders, and sales."""
    today = date.today()
    sales_df = build_seasonal_sales_dataframe(months=months, reference_date=today)
    purchase_orders = build_purchase_orders_data(today)
    customer_orders = build_customer_orders_data(today)
    sample_users = get_sample_users()

    counts: dict[str, int] = {
        "users_created": 0,
        "suppliers_created": 0,
        "raw_materials_created": 0,
        "products_created": 0,
        "bom_created": 0,
        "purchase_orders_created": 0,
        "customer_orders_created": 0,
        "order_items_created": 0,
        "sales_history_created": 0,
    }

    with db_transaction() as cursor:
        if reset:
            reset_domain_data(cursor)

        admin_id = _resolve_admin_id(cursor)

        # 1. Sample Manager & Staff Accounts (hashed passwords via Werkzeug).
        user_id_map: dict[str, int] = {}
        for spec in sample_users:
            cursor.execute("SELECT id FROM users WHERE user_id = %s LIMIT 1", (spec.user_id,))
            existing_user = cursor.fetchone()
            if existing_user:
                user_id_map[spec.user_id] = int(existing_user["id"])
                continue

            pw_hash = generate_password_hash(spec.password)
            cursor.execute(
                """
                INSERT INTO users (user_id, full_name, email, password_hash, role, is_active, created_by)
                VALUES (%s, %s, %s, %s, %s, 1, %s)
                """,
                (spec.user_id, spec.full_name, spec.email, pw_hash, spec.role, admin_id),
            )
            new_uid = int(cursor.lastrowid)
            user_id_map[spec.user_id] = new_uid
            counts["users_created"] += 1

            cursor.execute(
                """
                INSERT INTO audit_logs (
                    actor_user_id, actor_handle, actor_role, action,
                    entity_type, entity_id, summary, new_values
                )
                VALUES (%s, %s, %s, 'CREATE', 'users', %s, %s, %s)
                """,
                (
                    admin_id,
                    "SYSTEM_SEED",
                    "system",
                    str(new_uid),
                    f"Seeded sample {spec.role} account '{spec.user_id}'",
                    json.dumps({"user_id": spec.user_id, "role": spec.role, "is_active": 1}),
                ),
            )

        actor_id = admin_id or user_id_map.get("mgr_ops")

        # 2. Suppliers.
        supplier_id_map: dict[str, int] = {}
        for sup in SUPPLIERS_DATA:
            cursor.execute(
                "SELECT id FROM suppliers WHERE supplier_code = %s LIMIT 1",
                (sup["supplier_code"],),
            )
            row = cursor.fetchone()
            if row:
                supplier_id_map[sup["supplier_code"]] = int(row["id"])
                continue
            cursor.execute(
                """
                INSERT INTO suppliers (
                    supplier_code, name, contact_person, phone, email, address,
                    lead_time_days, is_active, notes, created_by, updated_by
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, 1, %s, %s, %s)
                """,
                (
                    sup["supplier_code"],
                    sup["name"],
                    sup["contact_person"],
                    sup["phone"],
                    sup["email"],
                    sup["address"],
                    sup["lead_time_days"],
                    sup["notes"],
                    actor_id,
                    actor_id,
                ),
            )
            supplier_id_map[sup["supplier_code"]] = int(cursor.lastrowid)
            counts["suppliers_created"] += 1

        # 3. Raw Materials (fabrics, trims, threads, packaging).
        material_id_map: dict[str, int] = {}
        for mat in RAW_MATERIALS_DATA:
            cursor.execute(
                "SELECT id FROM raw_materials WHERE material_code = %s LIMIT 1",
                (mat["material_code"],),
            )
            row = cursor.fetchone()
            if row:
                material_id_map[mat["material_code"]] = int(row["id"])
                continue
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
                    mat["material_code"],
                    mat["name"],
                    mat["category"],
                    mat["color_finish"],
                    mat["unit_of_measure"],
                    mat["current_stock"],
                    mat["reorder_level"],
                    mat["unit_cost"],
                    supplier_id_map[mat["supplier_code"]],
                    mat["storage_location"],
                    actor_id,
                    actor_id,
                ),
            )
            material_id_map[mat["material_code"]] = int(cursor.lastrowid)
            counts["raw_materials_created"] += 1

        # 4. Finished Products.
        product_id_map: dict[str, int] = {}
        product_price_map: dict[str, Decimal] = {}
        for prod in PRODUCTS_DATA:
            product_price_map[prod["sku"]] = prod["unit_price"]
            cursor.execute("SELECT id FROM products WHERE sku = %s LIMIT 1", (prod["sku"],))
            row = cursor.fetchone()
            if row:
                product_id_map[prod["sku"]] = int(row["id"])
                continue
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
                    prod["sku"],
                    prod["name"],
                    prod["category"],
                    prod["size_variant"],
                    prod["color_variant"],
                    prod["unit_price"],
                    prod["production_cost"],
                    prod["current_stock"],
                    prod["reorder_level"],
                    prod["lead_time_days"],
                    prod["description"],
                    actor_id,
                    actor_id,
                ),
            )
            product_id_map[prod["sku"]] = int(cursor.lastrowid)
            counts["products_created"] += 1

        # 5. Bill of Materials.
        for sku, mat_code, qty_per_unit, wastage_pct, notes in BOM_MAPPINGS:
            pid = product_id_map[sku]
            mid = material_id_map[mat_code]
            cursor.execute(
                """
                SELECT id FROM bill_of_materials
                WHERE product_id = %s AND raw_material_id = %s
                LIMIT 1
                """,
                (pid, mid),
            )
            if cursor.fetchone():
                continue
            cursor.execute(
                """
                INSERT INTO bill_of_materials (
                    product_id, raw_material_id, quantity_per_unit, wastage_pct,
                    notes, created_by, updated_by
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (pid, mid, qty_per_unit, wastage_pct, notes, actor_id, actor_id),
            )
            counts["bom_created"] += 1

        # 6. Purchase Orders.
        for po in purchase_orders:
            cursor.execute(
                "SELECT id FROM purchase_orders WHERE po_number = %s LIMIT 1",
                (po["po_number"],),
            )
            if cursor.fetchone():
                continue
            cursor.execute(
                """
                INSERT INTO purchase_orders (
                    po_number, supplier_id, raw_material_id, quantity_ordered,
                    quantity_received, unit_cost, order_date, expected_delivery_date,
                    received_date, status, notes, created_by, updated_by
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    po["po_number"],
                    supplier_id_map[po["supplier_code"]],
                    material_id_map[po["material_code"]],
                    po["quantity_ordered"],
                    po["quantity_received"],
                    po["unit_cost"],
                    po["order_date"],
                    po["expected_delivery_date"],
                    po["received_date"],
                    po["status"],
                    po["notes"],
                    actor_id,
                    actor_id,
                ),
            )
            counts["purchase_orders_created"] += 1

        # 7. Customer Orders & Order Items.
        for order in customer_orders:
            cursor.execute(
                "SELECT id FROM customer_orders WHERE order_number = %s LIMIT 1",
                (order["order_number"],),
            )
            if cursor.fetchone():
                continue

            total_amount = sum(
                (product_price_map[sku] * Decimal(qty) for sku, qty in order["items"]),
                Decimal("0.00"),
            )
            assigned_id = user_id_map.get(order["assigned_handle"], actor_id)
            cursor.execute(
                """
                INSERT INTO customer_orders (
                    order_number, customer_name, customer_phone, customer_email,
                    order_date, due_date, due_time, priority, status, total_amount,
                    bom_deducted, fulfilled_at, notes, assigned_to, created_by, updated_by
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    order["order_number"],
                    order["customer_name"],
                    order["customer_phone"],
                    order["customer_email"],
                    order["order_date"],
                    order["due_date"],
                    order["due_time"],
                    order["priority"],
                    order["status"],
                    total_amount,
                    order["bom_deducted"],
                    order["fulfilled_at"],
                    order["notes"],
                    assigned_id,
                    actor_id,
                    actor_id,
                ),
            )
            order_id = int(cursor.lastrowid)
            counts["customer_orders_created"] += 1

            item_rows = [
                (order_id, product_id_map[sku], qty, product_price_map[sku])
                for sku, qty in order["items"]
            ]
            cursor.executemany(
                """
                INSERT INTO order_items (order_id, product_id, quantity, unit_price)
                VALUES (%s, %s, %s, %s)
                """,
                item_rows,
            )
            counts["order_items_created"] += len(item_rows)

        # 8. 18 Months of Seasonal Sales History (idempotent unless --reset or empty).
        cursor.execute("SELECT COUNT(*) AS cnt FROM sales_history")
        existing_sales = int(cursor.fetchone()["cnt"])
        if existing_sales == 0:
            sales_rows = [
                (
                    product_id_map[row.sku],
                    row.sale_date,
                    int(row.quantity_sold),
                    Decimal(f"{row.unit_price:.2f}"),
                    row.sales_channel,
                    actor_id,
                )
                for row in sales_df.itertuples(index=False)
            ]
            batch_size = 1000
            for start in range(0, len(sales_rows), batch_size):
                cursor.executemany(
                    """
                    INSERT INTO sales_history (
                        product_id, sale_date, quantity_sold, unit_price,
                        sales_channel, recorded_by
                    )
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    sales_rows[start : start + batch_size],
                )
            counts["sales_history_created"] = len(sales_rows)
        else:
            LOGGER.info(
                "sales_history already has %d row(s); pass --reset to regenerate.",
                existing_sales,
            )

    return counts


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI options for database seeding."""
    parser = argparse.ArgumentParser(
        description="Seed realistic multi-user, inventory, BOM, order, and 18-month sales data."
    )
    parser.add_argument(
        "--months",
        type=int,
        default=DEFAULT_MONTHS,
        help="Number of trailing months of seasonal sales to generate (default: 18).",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Clear existing domain tables & sample manager/staff accounts before re-seeding.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Generate and validate Pandas/NumPy datasets without connecting to MySQL.",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=None,
        help="Optional path to .env configuration file.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Execute the seed workflow."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    args = parse_args(argv)

    if args.months < 1 or args.months > 60:
        LOGGER.error("--months must be between 1 and 60.")
        return 1

    load_environment(args.env_file)
    flask_env = (os.getenv("FLASK_ENV") or "development").strip().lower()
    if (
        flask_env == "production"
        and not os.getenv("SEED_MANAGER_PASSWORD")
        and not os.getenv("SEED_STAFF_PASSWORD")
        and not args.dry_run
    ):
        LOGGER.error(
            "Refusing to seed sample accounts with default dev passwords when FLASK_ENV=production."
        )
        return 1

    if args.dry_run:
        today = date.today()
        sales_df = build_seasonal_sales_dataframe(months=args.months, reference_date=today)
        low_materials = sum(1 for m in RAW_MATERIALS_DATA if m["current_stock"] <= m["reorder_level"])
        low_products = sum(1 for p in PRODUCTS_DATA if p["current_stock"] <= p["reorder_level"])
        LOGGER.info(
            "[DRY-RUN] Sample users=%d, suppliers=%d, materials=%d (low_stock=%d), "
            "products=%d (low_stock=%d), bom_rows=%d, purchase_orders=%d, customer_orders=%d",
            len(get_sample_users()),
            len(SUPPLIERS_DATA),
            len(RAW_MATERIALS_DATA),
            low_materials,
            len(PRODUCTS_DATA),
            low_products,
            len(BOM_MAPPINGS),
            len(build_purchase_orders_data(today)),
            len(build_customer_orders_data(today)),
        )
        LOGGER.info(
            "[DRY-RUN] Generated %d seasonal sales rows spanning %s to %s (%d total units).",
            len(sales_df),
            sales_df["sale_date"].min(),
            sales_df["sale_date"].max(),
            int(sales_df["quantity_sold"].sum()),
        )
        return 0

    try:
        db_config = DatabaseConfig.from_env(args.env_file)
        init_pool(db_config, force_reinit=True)
        counts = seed_all(months=args.months, reset=args.reset)
        LOGGER.info("Seeding completed successfully: %s", counts)
        return 0
    except DatabaseError as exc:
        LOGGER.error("Database seeding failed: %s", exc)
        return 1
    finally:
        close_pool()


if __name__ == "__main__":
    raise SystemExit(main())
