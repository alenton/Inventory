"""CLI Database Initializer & Super-Admin Bootstrap Script.

Executes all MySQL DDL scripts in ``database/`` in sorted order and creates the
initial Super-Admin account using credentials from ``.env``.

Usage:
    python scripts/init_db.py
    python scripts/init_db.py --dry-run
    python scripts/init_db.py --update-admin-password
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import logging
import os
from pathlib import Path
import re
import sys

# Ensure repository root is importable when invoked as `python scripts/init_db.py`.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import mysql.connector  # noqa: E402
from mysql.connector import Error as MySQLError  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

from app.db import (  # noqa: E402
    DatabaseConfig,
    DatabaseError,
    close_pool,
    db_transaction,
    health_check,
    init_pool,
    load_environment,
)

LOGGER = logging.getLogger("init_db")
DEFAULT_SCHEMA_DIR = PROJECT_ROOT / "database"
_PLACEHOLDER_ADMIN_PASSWORD = "ChangeMe!StrongAdminPass123"
_DB_PREAMBLE_RE = re.compile(r"^(?:CREATE\s+DATABASE|USE)\b", re.IGNORECASE)


@dataclass(frozen=True)
class AdminBootstrapConfig:
    """Validated Super-Admin account settings loaded from environment variables."""

    user_id: str
    full_name: str
    email: str | None
    password: str

    @classmethod
    def from_env(cls) -> AdminBootstrapConfig:
        """Load and validate Super-Admin bootstrap settings from environment."""
        user_id = (os.getenv("ADMIN_USER_ID") or "admin").strip()
        full_name = (os.getenv("ADMIN_FULL_NAME") or "System Administrator").strip()
        email_raw = (os.getenv("ADMIN_EMAIL") or "").strip()
        email = email_raw or None
        password = os.getenv("ADMIN_PASSWORD") or ""

        if len(user_id) < 3 or len(user_id) > 64:
            raise ValueError("ADMIN_USER_ID must be between 3 and 64 characters.")
        if not full_name:
            raise ValueError("ADMIN_FULL_NAME must not be empty.")
        if len(password) < 8:
            raise ValueError(
                "ADMIN_PASSWORD must be set in .env and be at least 8 characters long."
            )

        flask_env = (os.getenv("FLASK_ENV") or "development").strip().lower()
        if password == _PLACEHOLDER_ADMIN_PASSWORD:
            if flask_env == "production":
                raise ValueError(
                    "Refusing to bootstrap production Super-Admin with the .env.example placeholder password."
                )
            LOGGER.warning(
                "ADMIN_PASSWORD matches the .env.example placeholder; change it before deployment."
            )

        return cls(
            user_id=user_id,
            full_name=full_name,
            email=email,
            password=password,
        )


def split_sql_statements(sql_text: str) -> list[str]:
    """Split a MySQL script into executable statements, ignoring comments and quotes."""
    statements: list[str] = []
    buffer: list[str] = []
    length = len(sql_text)
    i = 0

    in_single_quote = False
    in_double_quote = False
    in_backtick = False
    in_line_comment = False
    in_block_comment = False

    while i < length:
        ch = sql_text[i]
        nxt = sql_text[i + 1] if i + 1 < length else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                buffer.append(" ")
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue

        if in_single_quote:
            buffer.append(ch)
            if ch == "\\" and nxt:
                buffer.append(nxt)
                i += 2
                continue
            if ch == "'" and nxt == "'":
                buffer.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_single_quote = False
            i += 1
            continue

        if in_double_quote:
            buffer.append(ch)
            if ch == "\\" and nxt:
                buffer.append(nxt)
                i += 2
                continue
            if ch == '"' and nxt == '"':
                buffer.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_double_quote = False
            i += 1
            continue

        if in_backtick:
            buffer.append(ch)
            if ch == "`" and nxt == "`":
                buffer.append(nxt)
                i += 2
                continue
            if ch == "`":
                in_backtick = False
            i += 1
            continue

        # Comment entry checks outside quotes.
        if ch == "-" and nxt == "-" and (i + 2 >= length or sql_text[i + 2] in " \t\r\n"):
            in_line_comment = True
            i += 2
            continue
        if ch == "#":
            in_line_comment = True
            i += 1
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue

        # Quote entry checks.
        if ch == "'":
            in_single_quote = True
            buffer.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double_quote = True
            buffer.append(ch)
            i += 1
            continue
        if ch == "`":
            in_backtick = True
            buffer.append(ch)
            i += 1
            continue

        if ch == ";":
            stmt = "".join(buffer).strip()
            if stmt:
                statements.append(stmt)
            buffer.clear()
            i += 1
            continue

        buffer.append(ch)
        i += 1

    trailing = "".join(buffer).strip()
    if trailing:
        statements.append(trailing)

    return statements


def load_schema_statements(schema_dir: Path) -> list[tuple[Path, list[str]]]:
    """Read and parse all ``*.sql`` files in ``schema_dir`` in sorted order."""
    if not schema_dir.is_dir():
        raise FileNotFoundError(f"Schema directory does not exist: {schema_dir}")

    sql_files = sorted(schema_dir.glob("*.sql"))
    if not sql_files:
        raise FileNotFoundError(f"No .sql schema files found in: {schema_dir}")

    parsed: list[tuple[Path, list[str]]] = []
    for sql_file in sql_files:
        content = sql_file.read_text(encoding="utf-8")
        statements = [
            stmt
            for stmt in split_sql_statements(content)
            if not _DB_PREAMBLE_RE.match(stmt)
        ]
        parsed.append((sql_file, statements))
    return parsed


def ensure_database_exists(config: DatabaseConfig) -> None:
    """Create the target MySQL database if missing, or verify direct access."""
    try:
        conn = mysql.connector.connect(**config.to_connection_kwargs(include_database=False))
    except MySQLError as exc:
        raise DatabaseError(
            f"Unable to connect to MySQL at {config.host}:{config.port} as '{config.user}': {exc.msg}"
        ) from exc

    try:
        cursor = conn.cursor()
        try:
            cursor.execute(
                f"CREATE DATABASE IF NOT EXISTS `{config.database}` "
                "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
            )
            conn.commit()
        except MySQLError as create_exc:
            # A restricted app user may lack CREATE DATABASE privileges even when the DB exists.
            try:
                test_conn = mysql.connector.connect(
                    **config.to_connection_kwargs(include_database=True)
                )
                test_conn.close()
                LOGGER.info(
                    "Database '%s' already exists and is accessible; continuing.",
                    config.database,
                )
            except MySQLError:
                raise DatabaseError(
                    f"Cannot create or access database '{config.database}': {create_exc.msg}"
                ) from create_exc
        finally:
            cursor.close()
    finally:
        conn.close()


def apply_schemas(config: DatabaseConfig, parsed_files: list[tuple[Path, list[str]]]) -> int:
    """Execute parsed DDL statements sequentially against the configured database."""
    conn = mysql.connector.connect(**config.to_connection_kwargs(include_database=True))
    total_executed = 0
    try:
        cursor = conn.cursor(buffered=True)
        try:
            for sql_file, statements in parsed_files:
                for idx, stmt in enumerate(statements, start=1):
                    try:
                        cursor.execute(stmt)
                    except MySQLError as exc:
                        conn.rollback()
                        raise DatabaseError(
                            f"Failed in {sql_file.name} (statement #{idx}): {exc.msg}"
                        ) from exc
                conn.commit()
                total_executed += len(statements)
                LOGGER.info("Applied %s (%d statements).", sql_file.name, len(statements))
        finally:
            cursor.close()
    finally:
        conn.close()
    return total_executed


def bootstrap_super_admin(
    admin_cfg: AdminBootstrapConfig,
    *,
    update_password: bool = False,
) -> str:
    """Create the initial Super-Admin account (or optionally update its password)."""
    password_hash = generate_password_hash(admin_cfg.password)

    with db_transaction() as cursor:
        cursor.execute(
            "SELECT id, user_id, role, is_active FROM users WHERE user_id = %s LIMIT 1",
            (admin_cfg.user_id,),
        )
        existing = cursor.fetchone()

        if existing is None:
            cursor.execute(
                """
                INSERT INTO users (user_id, full_name, email, password_hash, role, is_active)
                VALUES (%s, %s, %s, %s, 'admin', 1)
                """,
                (admin_cfg.user_id, admin_cfg.full_name, admin_cfg.email, password_hash),
            )
            new_id = int(cursor.lastrowid)
            audit_payload = {
                "user_id": admin_cfg.user_id,
                "full_name": admin_cfg.full_name,
                "email": admin_cfg.email,
                "role": "admin",
                "is_active": 1,
            }
            cursor.execute(
                """
                INSERT INTO audit_logs (
                    actor_user_id, actor_handle, actor_role, action,
                    entity_type, entity_id, summary, new_values
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    None,
                    "SYSTEM",
                    "system",
                    "CREATE",
                    "users",
                    str(new_id),
                    f"Bootstrapped default Super-Admin account '{admin_cfg.user_id}'",
                    json.dumps(audit_payload),
                ),
            )
            return f"created (id={new_id}, user_id='{admin_cfg.user_id}')"

        if update_password:
            cursor.execute(
                """
                UPDATE users
                SET full_name = %s,
                    email = %s,
                    password_hash = %s,
                    role = 'admin',
                    is_active = 1,
                    failed_login_attempts = 0,
                    locked_until = NULL
                WHERE id = %s
                """,
                (admin_cfg.full_name, admin_cfg.email, password_hash, existing["id"]),
            )
            cursor.execute(
                """
                INSERT INTO audit_logs (
                    actor_user_id, actor_handle, actor_role, action,
                    entity_type, entity_id, summary, new_values
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    None,
                    "SYSTEM",
                    "system",
                    "UPDATE",
                    "users",
                    str(existing["id"]),
                    f"Updated Super-Admin credentials for '{admin_cfg.user_id}' via init_db CLI",
                    json.dumps(
                        {
                            "user_id": admin_cfg.user_id,
                            "role": "admin",
                            "is_active": 1,
                            "password_rotated": True,
                        }
                    ),
                ),
            )
            return f"updated (id={existing['id']}, user_id='{admin_cfg.user_id}')"

        return f"already exists (id={existing['id']}, user_id='{admin_cfg.user_id}')"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI flags for database initialization."""
    parser = argparse.ArgumentParser(
        description="Initialize Smart Inventory MySQL schemas and default Super-Admin user."
    )
    parser.add_argument(
        "--schema-dir",
        type=Path,
        default=DEFAULT_SCHEMA_DIR,
        help="Directory containing ordered *.sql DDL scripts (default: database/).",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=None,
        help="Optional path to .env configuration file.",
    )
    parser.add_argument(
        "--skip-admin",
        action="store_true",
        help="Execute SQL schemas without creating or updating the Super-Admin account.",
    )
    parser.add_argument(
        "--update-admin-password",
        action="store_true",
        help="Rotate the existing Super-Admin password hash from ADMIN_PASSWORD.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate configuration and parse SQL scripts without connecting to MySQL.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Run schema initialization and Super-Admin bootstrap."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    args = parse_args(argv)

    loaded_env = load_environment(args.env_file)
    if loaded_env:
        LOGGER.info("Loaded environment from %s", loaded_env)
    else:
        LOGGER.info("No .env file found; reading configuration from process environment.")

    try:
        db_config = DatabaseConfig.from_env(args.env_file)
        parsed_files = load_schema_statements(args.schema_dir)
        admin_cfg = None if args.skip_admin else AdminBootstrapConfig.from_env()
    except (ValueError, FileNotFoundError, DatabaseError) as exc:
        LOGGER.error("Configuration/validation error: %s", exc)
        return 1

    total_statements = sum(len(stmts) for _, stmts in parsed_files)
    LOGGER.info(
        "Prepared %d SQL file(s) (%d statements) for database '%s'.",
        len(parsed_files),
        total_statements,
        db_config.database,
    )

    if args.dry_run:
        for sql_file, stmts in parsed_files:
            LOGGER.info("[DRY-RUN] %s -> %d statement(s)", sql_file.name, len(stmts))
        if admin_cfg:
            LOGGER.info(
                "[DRY-RUN] Super-Admin config validated for user_id='%s'.",
                admin_cfg.user_id,
            )
        return 0

    try:
        ensure_database_exists(db_config)
        executed = apply_schemas(db_config, parsed_files)
        init_pool(db_config, force_reinit=True)

        admin_status = "skipped"
        if admin_cfg is not None:
            admin_status = bootstrap_super_admin(
                admin_cfg,
                update_password=args.update_admin_password,
            )

        status = health_check()
        if not status.get("ok"):
            LOGGER.error("Post-initialization health check failed: %s", status.get("error"))
            return 1

        LOGGER.info(
            "Database initialization complete: executed=%d statements, mysql=%s, "
            "database=%s, pool=%s(%s), super_admin=%s",
            executed,
            status.get("mysql_version"),
            status.get("database"),
            status.get("pool_name"),
            status.get("pool_size"),
            admin_status,
        )
        return 0
    except DatabaseError as exc:
        LOGGER.error("Database initialization failed: %s", exc)
        return 1
    finally:
        close_pool()


if __name__ == "__main__":
    raise SystemExit(main())
