"""Shared numeric, date, and code validation helpers for service modules."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import re
from typing import Any

CODE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._-]{2,40}$")


def parse_nonneg_int(raw: Any, label: str) -> int:
    """Parse an integer ``>= 0`` or raise ``ValueError``."""
    if isinstance(raw, bool):
        raise ValueError(f"{label} must be a whole number.")
    try:
        val = int(str(raw).strip()) if not isinstance(raw, int) else raw
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must be a whole number.") from exc
    if val < 0:
        raise ValueError(f"{label} must be zero or greater.")
    return val


def parse_positive_int(raw: Any, label: str) -> int:
    """Parse an integer ``> 0`` or raise ``ValueError``."""
    val = parse_nonneg_int(raw, label)
    if val <= 0:
        raise ValueError(f"{label} must be greater than zero.")
    return val


def parse_nonneg_decimal(
    raw: Any,
    label: str,
    *,
    scale: str = "0.001",
) -> Decimal:
    """Parse a fixed-precision ``Decimal >= 0`` or raise ``ValueError``."""
    if isinstance(raw, bool) or raw is None:
        raise ValueError(f"{label} must be a valid decimal number.")
    try:
        text = str(raw).strip() if not isinstance(raw, Decimal) else str(raw)
        if not text:
            raise ValueError(f"{label} is required.")
        val = Decimal(text).quantize(Decimal(scale), rounding=ROUND_HALF_UP)
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"{label} must be a valid decimal number.") from exc
    if val < Decimal("0"):
        raise ValueError(f"{label} must be zero or greater.")
    return val


def parse_positive_decimal(
    raw: Any,
    label: str,
    *,
    scale: str = "0.001",
) -> Decimal:
    """Parse a fixed-precision ``Decimal > 0`` or raise ``ValueError``."""
    val = parse_nonneg_decimal(raw, label, scale=scale)
    if val <= Decimal("0"):
        raise ValueError(f"{label} must be greater than zero.")
    return val


def parse_iso_date(raw: Any, label: str) -> date:
    """Parse a ``date`` object or ``YYYY-MM-DD`` string."""
    if isinstance(raw, datetime):
        return raw.date()
    if isinstance(raw, date):
        return raw
    text = str(raw or "").strip()
    if not text:
        raise ValueError(f"{label} is required.")
    try:
        return date.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"{label} must be in YYYY-MM-DD format.") from exc


def parse_optional_time(raw: Any, label: str = "Time") -> time | None:
    """Parse an optional ``time``, ``timedelta``, or ``HH:MM``/``HH:MM:SS`` string."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None
    if isinstance(raw, time):
        return raw
    if isinstance(raw, timedelta):
        total_seconds = int(raw.total_seconds()) % 86400
        hours, rem = divmod(total_seconds, 3600)
        minutes, seconds = divmod(rem, 60)
        return time(hours, minutes, seconds)
    text = str(raw).strip()
    for fmt in ("%H:%M:%S", "%H:%M"):
        try:
            return datetime.strptime(text, fmt).time()
        except ValueError:
            continue
    raise ValueError(f"{label} must be in HH:MM or HH:MM:SS format.")
