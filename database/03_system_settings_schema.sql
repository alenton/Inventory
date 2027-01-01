-- =============================================================================
-- Smart Inventory & Sales Dashboard
-- File: database/03_system_settings_schema.sql
-- Phase 9: Global System Settings & Alert Thresholds Schema
-- =============================================================================

SET NAMES utf8mb4;
SET time_zone = '+00:00';

USE `smart_inventory_db`;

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
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Admin-configured global alert thresholds and operational parameters';

INSERT IGNORE INTO `system_settings` (`setting_key`, `setting_value`, `value_type`, `description`)
VALUES
    ('global_product_low_stock_threshold', '10', 'int', 'Default minimum stock threshold for finished products'),
    ('global_material_low_stock_threshold', '25.000', 'decimal', 'Default minimum stock threshold for fabrics and raw materials'),
    ('order_deadline_warning_days', '3', 'int', 'Days prior to due_date to flag approaching order deadlines');
