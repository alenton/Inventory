"""Database configuration, connection pooling, and parameterized query helpers.

Uses ``mysql.connector.pooling.MySQLConnectionPool`` with explicit transaction
boundaries, buffered dictionary cursors, and strict parameterized SQL execution.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import threading
from typing import Any

from dotenv import load_dotenv
import mysql.connector
from mysql.connector import Error as MySQLError
from mysql.connector import pooling

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ENV_PATH = PROJECT_ROOT / ".env"

QueryParams = Sequence[Any] | Mapping[str, Any] | None

_VALID_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_pool_lock = threading.Lock()
_pool: pooling.MySQLConnectionPool | None = None
_pool_config: DatabaseConfig | None = None


class DatabaseError(RuntimeError):
    """Base exception raised for database configuration or execution failures."""


class DatabaseConfigError(DatabaseError):
    """Raised when required database configuration values are missing or invalid."""


class DatabaseConnectionError(DatabaseError):
    """Raised when acquiring or validating a pooled MySQL connection fails."""


class DatabaseQueryError(DatabaseError):
    """Raised when executing a parameterized SQL query fails."""


def load_environment(env_path: Path | None = None) -> Path | None:
    """Load environment variables from ``.env`` without overriding process env vars."""
    target = env_path or DEFAULT_ENV_PATH
    if target.is_file():
        load_dotenv(dotenv_path=target, override=False)
        return target
    return None


def _parse_int_env(name: str, default: int, *, minimum: int, maximum: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise DatabaseConfigError(f"Environment variable {name} must be an integer.") from exc
    if value < minimum or value > maximum:
        raise DatabaseConfigError(
            f"Environment variable {name} must be between {minimum} and {maximum}."
        )
    return value


@dataclass(frozen=True)
class DatabaseConfig:
    """Immutable MySQL 8.0+ connection and pool configuration."""

    host: str
    port: int
    database: str
    user: str
    password: str
    pool_name: str = "inventory_pool"
    pool_size: int = 10
    connect_timeout: int = 10
    charset: str = "utf8mb4"
    collation: str = "utf8mb4_unicode_ci"

    @classmethod
    def from_env(cls, env_path: Path | None = None) -> DatabaseConfig:
        """Build a validated ``DatabaseConfig`` from environment variables."""
        load_environment(env_path)

        host = (os.getenv("DB_HOST") or "127.0.0.1").strip()
        port = _parse_int_env("DB_PORT", 3306, minimum=1, maximum=65535)
        database = (os.getenv("DB_NAME") or "smart_inventory_db").strip()
        user = (os.getenv("DB_USER") or "").strip()
        password = os.getenv("DB_PASSWORD")
        pool_name = (os.getenv("DB_POOL_NAME") or "inventory_pool").strip()
        pool_size = _parse_int_env("DB_POOL_SIZE", 10, minimum=1, maximum=32)
        connect_timeout = _parse_int_env("DB_CONNECT_TIMEOUT", 10, minimum=1, maximum=120)

        if not host:
            raise DatabaseConfigError("DB_HOST must not be empty.")
        if not _VALID_IDENTIFIER_RE.match(database):
            raise DatabaseConfigError(
                "DB_NAME must contain only letters, digits, and underscores (1-64 chars)."
            )
        if not user:
            raise DatabaseConfigError("DB_USER must be set in the environment or .env file.")
        if password is None:
            raise DatabaseConfigError("DB_PASSWORD must be set in the environment or .env file.")
        if not _VALID_IDENTIFIER_RE.match(pool_name):
            raise DatabaseConfigError(
                "DB_POOL_NAME must contain only letters, digits, and underscores (1-64 chars)."
            )

        return cls(
            host=host,
            port=port,
            database=database,
            user=user,
            password=password,
            pool_name=pool_name,
            pool_size=pool_size,
            connect_timeout=connect_timeout,
        )

    def to_connection_kwargs(self, *, include_database: bool = True) -> dict[str, Any]:
        """Return keyword arguments suitable for ``mysql.connector.connect``."""
        kwargs: dict[str, Any] = {
            "host": self.host,
            "port": self.port,
            "user": self.user,
            "password": self.password,
            "connection_timeout": self.connect_timeout,
            "charset": self.charset,
            "collation": self.collation,
            "autocommit": False,
        }
        if include_database:
            kwargs["database"] = self.database
        return kwargs


def init_pool(
    config: DatabaseConfig | None = None,
    *,
    force_reinit: bool = False,
) -> pooling.MySQLConnectionPool:
    """Initialize and return the singleton MySQL connection pool."""
    global _pool, _pool_config

    resolved_config = config or DatabaseConfig.from_env()

    with _pool_lock:
        if _pool is not None and not force_reinit:
            return _pool

        try:
            pool_kwargs = resolved_config.to_connection_kwargs(include_database=True)
            _pool = pooling.MySQLConnectionPool(
                pool_name=resolved_config.pool_name,
                pool_size=resolved_config.pool_size,
                pool_reset_session=True,
                **pool_kwargs,
            )
            _pool_config = resolved_config
            return _pool
        except MySQLError as exc:
            _pool = None
            _pool_config = None
            raise DatabaseConnectionError(
                f"Failed to initialize MySQL connection pool '{resolved_config.pool_name}': "
                f"{exc.msg}"
            ) from exc


def get_pool() -> pooling.MySQLConnectionPool:
    """Return the active connection pool, initializing it lazily from env if needed."""
    global _pool
    if _pool is None:
        return init_pool()
    return _pool


def get_pool_config() -> DatabaseConfig | None:
    """Return the configuration used to initialize the active pool, if any."""
    return _pool_config


def close_pool() -> None:
    """Reset the module-level pool reference (primarily for tests and shutdown)."""
    global _pool, _pool_config
    with _pool_lock:
        _pool = None
        _pool_config = None


def get_connection() -> pooling.PooledMySQLConnection:
    """Acquire a verified connection from the pool.

    Callers should prefer ``db_connection()``, ``db_cursor()``, or
    ``db_transaction()`` to ensure connections are always returned to the pool.
    """
    pool = get_pool()
    try:
        conn = pool.get_connection()
        if not conn.is_connected():
            conn.reconnect(attempts=2, delay=0)
        else:
            conn.ping(reconnect=True, attempts=1, delay=0)
        return conn
    except MySQLError as exc:
        raise DatabaseConnectionError(
            f"Unable to obtain a live MySQL connection from pool: {exc.msg}"
        ) from exc


@contextmanager
def db_connection() -> Iterator[pooling.PooledMySQLConnection]:
    """Context manager that yields a pooled MySQL connection and returns it cleanly."""
    conn = get_connection()
    try:
        yield conn
    finally:
        try:
            if getattr(conn, "in_transaction", False):
                conn.rollback()
        except MySQLError:
            pass
        conn.close()


@contextmanager
def db_cursor(
    *,
    dictionary: bool = True,
    commit: bool = False,
    buffered: bool = True,
) -> Iterator[Any]:
    """Context manager providing a buffered cursor with optional auto-commit.

    Rolls back automatically on error and returns the connection to the pool.
    """
    with db_connection() as conn:
        cursor = conn.cursor(dictionary=dictionary, buffered=buffered)
        try:
            yield cursor
            if commit:
                conn.commit()
        except MySQLError as exc:
            try:
                conn.rollback()
            except MySQLError:
                pass
            raise DatabaseQueryError(f"Database query failed: {exc.msg}") from exc
        except Exception:
            try:
                conn.rollback()
            except MySQLError:
                pass
            raise
        finally:
            cursor.close()


@contextmanager
def db_transaction(
    *,
    dictionary: bool = True,
    buffered: bool = True,
) -> Iterator[Any]:
    """Context manager executing all yielded statements within an ACID transaction."""
    with db_connection() as conn:
        try:
            conn.start_transaction()
        except MySQLError as exc:
            raise DatabaseConnectionError(
                f"Failed to start MySQL transaction: {exc.msg}"
            ) from exc

        cursor = conn.cursor(dictionary=dictionary, buffered=buffered)
        try:
            yield cursor
            conn.commit()
        except MySQLError as exc:
            try:
                conn.rollback()
            except MySQLError:
                pass
            raise DatabaseQueryError(f"Transaction aborted: {exc.msg}") from exc
        except Exception:
            try:
                conn.rollback()
            except MySQLError:
                pass
            raise
        finally:
            cursor.close()


def fetch_one(sql: str, params: QueryParams = None) -> dict[str, Any] | None:
    """Execute a parameterized SELECT query and return a single row dict or None."""
    with db_cursor(dictionary=True, commit=False) as cursor:
        try:
            cursor.execute(sql, params)
            return cursor.fetchone()
        except MySQLError as exc:
            raise DatabaseQueryError(f"fetch_one failed: {exc.msg}") from exc


def fetch_all(sql: str, params: QueryParams = None) -> list[dict[str, Any]]:
    """Execute a parameterized SELECT query and return all rows as dicts."""
    with db_cursor(dictionary=True, commit=False) as cursor:
        try:
            cursor.execute(sql, params)
            return list(cursor.fetchall())
        except MySQLError as exc:
            raise DatabaseQueryError(f"fetch_all failed: {exc.msg}") from exc


def execute_insert(sql: str, params: QueryParams = None) -> int:
    """Execute a parameterized INSERT statement and return the generated ``lastrowid``."""
    with db_cursor(dictionary=False, commit=True) as cursor:
        try:
            cursor.execute(sql, params)
            return int(cursor.lastrowid)
        except MySQLError as exc:
            raise DatabaseQueryError(f"execute_insert failed: {exc.msg}") from exc


def execute_update(sql: str, params: QueryParams = None) -> int:
    """Execute a parameterized UPDATE/DELETE statement and return affected ``rowcount``."""
    with db_cursor(dictionary=False, commit=True) as cursor:
        try:
            cursor.execute(sql, params)
            return int(cursor.rowcount)
        except MySQLError as exc:
            raise DatabaseQueryError(f"execute_update failed: {exc.msg}") from exc


def execute_many(sql: str, params_seq: Sequence[QueryParams]) -> int:
    """Execute a batch of parameterized writes atomically inside a single transaction."""
    if not params_seq:
        return 0
    with db_transaction(dictionary=False) as cursor:
        try:
            cursor.executemany(sql, params_seq)
            return int(cursor.rowcount)
        except MySQLError as exc:
            raise DatabaseQueryError(f"execute_many failed: {exc.msg}") from exc


def health_check() -> dict[str, Any]:
    """Verify MySQL connectivity via the pool and return non-sensitive diagnostics."""
    try:
        row = fetch_one(
            "SELECT 1 AS ok, VERSION() AS mysql_version, DATABASE() AS database_name"
        )
        cfg = get_pool_config()
        return {
            "ok": bool(row and row.get("ok") == 1),
            "mysql_version": row.get("mysql_version") if row else None,
            "database": row.get("database_name") if row else None,
            "pool_name": cfg.pool_name if cfg else None,
            "pool_size": cfg.pool_size if cfg else None,
        }
    except DatabaseError as exc:
        return {
            "ok": False,
            "error": str(exc),
        }
