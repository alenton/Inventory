-- =============================================================================
-- Smart Inventory & Sales Dashboard
-- File: database/01_auth_schema.sql
-- Phase 2: MySQL 8.0+ User, Role & Audit Schema
-- Description:
--   Defines core authentication, role-based access control (RBAC), and
--   immutable audit logging tables. Password hashes are generated at the
--   application layer via werkzeug.security (PBKDF2/scrypt); plaintext secrets
--   are never stored.
-- =============================================================================

SET NAMES utf8mb4;
SET time_zone = '+00:00';

CREATE DATABASE IF NOT EXISTS `smart_inventory_db`
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE `smart_inventory_db`;

-- -----------------------------------------------------------------------------
-- Table: users
-- Stores application user accounts, hashed credentials, RBAC roles, lockout
-- counters, and lifecycle timestamps.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `users` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` VARCHAR(64) NOT NULL COMMENT 'Unique human-readable login handle',
    `full_name` VARCHAR(120) NOT NULL,
    `email` VARCHAR(160) NULL DEFAULT NULL COMMENT 'Optional unique contact email',
    `password_hash` VARCHAR(255) NOT NULL COMMENT 'Werkzeug PBKDF2/scrypt hash',
    `role` ENUM('admin', 'manager', 'staff') NOT NULL DEFAULT 'staff',
    `is_active` TINYINT(1) NOT NULL DEFAULT 1 COMMENT '1 = active, 0 = deactivated',
    `failed_login_attempts` INT UNSIGNED NOT NULL DEFAULT 0,
    `locked_until` DATETIME NULL DEFAULT NULL,
    `last_login` DATETIME NULL DEFAULT NULL,
    `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_users_user_id` (`user_id`),
    UNIQUE KEY `uq_users_email` (`email`),
    KEY `idx_users_role_active` (`role`, `is_active`),
    KEY `idx_users_created_by` (`created_by`),

    CONSTRAINT `fk_users_created_by`
        FOREIGN KEY (`created_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL
        ON UPDATE RESTRICT,
    CONSTRAINT `chk_users_user_id_nonempty`
        CHECK (CHAR_LENGTH(TRIM(`user_id`)) >= 3),
    CONSTRAINT `chk_users_full_name_nonempty`
        CHECK (CHAR_LENGTH(TRIM(`full_name`)) >= 1),
    CONSTRAINT `chk_users_password_hash_len`
        CHECK (CHAR_LENGTH(`password_hash`) >= 20),
    CONSTRAINT `chk_users_is_active`
        CHECK (`is_active` IN (0, 1))
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Application user accounts, role assignments, and login security state';

-- -----------------------------------------------------------------------------
-- Table: audit_logs
-- Tracks who created, modified, overrode, exported, or deleted records,
-- plus authentication security events with before/after JSON snapshots.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `audit_logs` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `actor_user_id` BIGINT UNSIGNED NULL DEFAULT NULL COMMENT 'FK to users.id; NULL for system or unauthenticated events',
    `actor_handle` VARCHAR(64) NOT NULL COMMENT 'Snapshot of actor user_id or SYSTEM at event time',
    `actor_role` ENUM('admin', 'manager', 'staff', 'system') NULL DEFAULT NULL,
    `action` ENUM(
        'CREATE',
        'UPDATE',
        'DELETE',
        'OVERRIDE',
        'STATUS_CHANGE',
        'EXPORT',
        'LOGIN_SUCCESS',
        'LOGIN_FAILED',
        'LOGOUT'
    ) NOT NULL,
    `entity_type` VARCHAR(64) NOT NULL COMMENT 'Target table or domain module (e.g. users, products, orders)',
    `entity_id` VARCHAR(64) NULL DEFAULT NULL COMMENT 'Target record identifier',
    `summary` VARCHAR(255) NOT NULL COMMENT 'Human-readable event summary',
    `old_values` JSON NULL DEFAULT NULL COMMENT 'Sanitized prior field values (never contains credentials)',
    `new_values` JSON NULL DEFAULT NULL COMMENT 'Sanitized new field values (never contains credentials)',
    `ip_address` VARCHAR(45) NULL DEFAULT NULL COMMENT 'Client IPv4 or IPv6 address',
    `user_agent` VARCHAR(255) NULL DEFAULT NULL COMMENT 'Truncated HTTP User-Agent header',
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (`id`),
    KEY `idx_audit_created_at` (`created_at` DESC),
    KEY `idx_audit_actor_created` (`actor_user_id`, `created_at` DESC),
    KEY `idx_audit_entity` (`entity_type`, `entity_id`, `created_at` DESC),
    KEY `idx_audit_action_created` (`action`, `created_at` DESC),

    CONSTRAINT `fk_audit_logs_actor`
        FOREIGN KEY (`actor_user_id`) REFERENCES `users` (`id`)
        ON DELETE SET NULL
        ON UPDATE RESTRICT,
    CONSTRAINT `chk_audit_actor_handle_nonempty`
        CHECK (CHAR_LENGTH(TRIM(`actor_handle`)) >= 1),
    CONSTRAINT `chk_audit_entity_type_nonempty`
        CHECK (CHAR_LENGTH(TRIM(`entity_type`)) >= 1),
    CONSTRAINT `chk_audit_summary_nonempty`
        CHECK (CHAR_LENGTH(TRIM(`summary`)) >= 1)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Immutable audit trail for CRUD, privileged overrides, exports, and auth events';
