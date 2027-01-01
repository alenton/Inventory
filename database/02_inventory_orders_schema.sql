-- =============================================================================
-- Smart Inventory & Sales Dashboard
-- File: database/02_inventory_orders_schema.sql
-- Phase 3: MySQL 8.0+ Inventory, BOM, Suppliers, Orders & Sales Schema
-- Prerequisite:
--   Run database/01_auth_schema.sql first so `smart_inventory_db` and `users`
--   exist before applying these tables and foreign keys.
-- =============================================================================

SET NAMES utf8mb4;
SET time_zone = '+00:00';

USE `smart_inventory_db`;

-- -----------------------------------------------------------------------------
-- 1. Table: suppliers
-- Vendors supplying fabrics, trims, packaging, and raw materials.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `suppliers` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `supplier_code` VARCHAR(32) NOT NULL COMMENT 'Unique vendor code (e.g. SUP-001)',
    `name` VARCHAR(150) NOT NULL,
    `contact_person` VARCHAR(120) NULL DEFAULT NULL,
    `phone` VARCHAR(32) NULL DEFAULT NULL,
    `email` VARCHAR(160) NULL DEFAULT NULL,
    `address` VARCHAR(255) NULL DEFAULT NULL,
    `lead_time_days` INT UNSIGNED NOT NULL DEFAULT 7 COMMENT 'Typical replenishment lead time in days',
    `is_active` TINYINT(1) NOT NULL DEFAULT 1,
    `notes` TEXT NULL,
    `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
    `updated_by` BIGINT UNSIGNED NULL DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_suppliers_code` (`supplier_code`),
    KEY `idx_suppliers_name` (`name`),
    KEY `idx_suppliers_active` (`is_active`),
    KEY `idx_suppliers_created_by` (`created_by`),
    KEY `idx_suppliers_updated_by` (`updated_by`),

    CONSTRAINT `fk_suppliers_created_by`
        FOREIGN KEY (`created_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE RESTRICT,
    CONSTRAINT `fk_suppliers_updated_by`
        FOREIGN KEY (`updated_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE RESTRICT,
    CONSTRAINT `chk_suppliers_code_nonempty`
        CHECK (CHAR_LENGTH(TRIM(`supplier_code`)) >= 2),
    CONSTRAINT `chk_suppliers_name_nonempty`
        CHECK (CHAR_LENGTH(TRIM(`name`)) >= 1),
    CONSTRAINT `chk_suppliers_is_active`
        CHECK (`is_active` IN (0, 1))
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Raw material and fabric vendors with replenishment lead times';

-- -----------------------------------------------------------------------------
-- 2. Table: raw_materials
-- Fabrics, trims, threads, packaging, and components tracked for BOM & alerts.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `raw_materials` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `material_code` VARCHAR(40) NOT NULL COMMENT 'Unique material SKU (e.g. FAB-COT-01)',
    `name` VARCHAR(150) NOT NULL,
    `category` ENUM('fabric', 'trim', 'thread', 'packaging', 'accessory', 'other') NOT NULL DEFAULT 'fabric',
    `color_finish` VARCHAR(80) NULL DEFAULT NULL,
    `unit_of_measure` ENUM('meters', 'yards', 'kg', 'grams', 'pieces', 'spools', 'rolls') NOT NULL DEFAULT 'meters',
    `current_stock` DECIMAL(12, 3) NOT NULL DEFAULT 0.000,
    `reorder_level` DECIMAL(12, 3) NOT NULL DEFAULT 10.000 COMMENT 'Threshold for automated low-stock alert',
    `unit_cost` DECIMAL(12, 2) NOT NULL DEFAULT 0.00,
    `preferred_supplier_id` BIGINT UNSIGNED NULL DEFAULT NULL,
    `storage_location` VARCHAR(80) NULL DEFAULT NULL,
    `is_active` TINYINT(1) NOT NULL DEFAULT 1,
    `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
    `updated_by` BIGINT UNSIGNED NULL DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_raw_materials_code` (`material_code`),
    KEY `idx_raw_materials_category` (`category`, `is_active`),
    KEY `idx_raw_materials_low_stock` (`is_active`, `current_stock`, `reorder_level`),
    KEY `idx_raw_materials_supplier` (`preferred_supplier_id`),
    KEY `idx_raw_materials_created_by` (`created_by`),
    KEY `idx_raw_materials_updated_by` (`updated_by`),

    CONSTRAINT `fk_raw_materials_supplier`
        FOREIGN KEY (`preferred_supplier_id`) REFERENCES `suppliers` (`id`)
        ON DELETE SET NULL ON UPDATE RESTRICT,
    CONSTRAINT `fk_raw_materials_created_by`
        FOREIGN KEY (`created_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE RESTRICT,
    CONSTRAINT `fk_raw_materials_updated_by`
        FOREIGN KEY (`updated_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE RESTRICT,
    CONSTRAINT `chk_raw_materials_code_nonempty`
        CHECK (CHAR_LENGTH(TRIM(`material_code`)) >= 2),
    CONSTRAINT `chk_raw_materials_name_nonempty`
        CHECK (CHAR_LENGTH(TRIM(`name`)) >= 1),
    CONSTRAINT `chk_raw_materials_stock_nonneg`
        CHECK (`current_stock` >= 0),
    CONSTRAINT `chk_raw_materials_reorder_nonneg`
        CHECK (`reorder_level` >= 0),
    CONSTRAINT `chk_raw_materials_cost_nonneg`
        CHECK (`unit_cost` >= 0),
    CONSTRAINT `chk_raw_materials_is_active`
        CHECK (`is_active` IN (0, 1))
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Fabrics, trims, and raw materials with threshold-based stock alerts';

-- -----------------------------------------------------------------------------
-- 3. Table: products
-- Finished SKUs available for sale or made-to-order production.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `products` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `sku` VARCHAR(40) NOT NULL COMMENT 'Unique product SKU (e.g. PRD-KUR-101)',
    `name` VARCHAR(160) NOT NULL,
    `category` VARCHAR(80) NOT NULL DEFAULT 'General',
    `size_variant` VARCHAR(40) NULL DEFAULT NULL,
    `color_variant` VARCHAR(60) NULL DEFAULT NULL,
    `unit_price` DECIMAL(12, 2) NOT NULL DEFAULT 0.00 COMMENT 'Admin-controlled selling price',
    `production_cost` DECIMAL(12, 2) NOT NULL DEFAULT 0.00,
    `current_stock` INT UNSIGNED NOT NULL DEFAULT 0,
    `reorder_level` INT UNSIGNED NOT NULL DEFAULT 10 COMMENT 'Threshold for automated low-stock alert',
    `lead_time_days` INT UNSIGNED NOT NULL DEFAULT 3,
    `description` TEXT NULL,
    `is_active` TINYINT(1) NOT NULL DEFAULT 1,
    `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
    `updated_by` BIGINT UNSIGNED NULL DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_products_sku` (`sku`),
    KEY `idx_products_category_active` (`category`, `is_active`),
    KEY `idx_products_low_stock` (`is_active`, `current_stock`, `reorder_level`),
    KEY `idx_products_created_by` (`created_by`),
    KEY `idx_products_updated_by` (`updated_by`),

    CONSTRAINT `fk_products_created_by`
        FOREIGN KEY (`created_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE RESTRICT,
    CONSTRAINT `fk_products_updated_by`
        FOREIGN KEY (`updated_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE RESTRICT,
    CONSTRAINT `chk_products_sku_nonempty`
        CHECK (CHAR_LENGTH(TRIM(`sku`)) >= 2),
    CONSTRAINT `chk_products_name_nonempty`
        CHECK (CHAR_LENGTH(TRIM(`name`)) >= 1),
    CONSTRAINT `chk_products_price_nonneg`
        CHECK (`unit_price` >= 0),
    CONSTRAINT `chk_products_cost_nonneg`
        CHECK (`production_cost` >= 0),
    CONSTRAINT `chk_products_is_active`
        CHECK (`is_active` IN (0, 1))
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Finished products catalog, pricing, and stock thresholds';

-- -----------------------------------------------------------------------------
-- 4. Table: bill_of_materials
-- Maps finished products to required raw materials (fabrics/trims) per unit.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `bill_of_materials` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `product_id` BIGINT UNSIGNED NOT NULL,
    `raw_material_id` BIGINT UNSIGNED NOT NULL,
    `quantity_per_unit` DECIMAL(12, 4) NOT NULL COMMENT 'Net material quantity consumed per 1 product unit',
    `wastage_pct` DECIMAL(5, 2) NOT NULL DEFAULT 0.00 COMMENT 'Cutting/processing wastage percentage (0-100)',
    `effective_quantity_per_unit` DECIMAL(14, 4)
        GENERATED ALWAYS AS (ROUND(`quantity_per_unit` * (1 + (`wastage_pct` / 100)), 4)) STORED NOT NULL
        COMMENT 'Gross requirement per product unit including wastage',
    `notes` VARCHAR(255) NULL DEFAULT NULL,
    `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
    `updated_by` BIGINT UNSIGNED NULL DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_bom_product_material` (`product_id`, `raw_material_id`),
    KEY `idx_bom_raw_material` (`raw_material_id`),
    KEY `idx_bom_created_by` (`created_by`),
    KEY `idx_bom_updated_by` (`updated_by`),

    CONSTRAINT `fk_bom_product`
        FOREIGN KEY (`product_id`) REFERENCES `products` (`id`)
        ON DELETE CASCADE ON UPDATE RESTRICT,
    CONSTRAINT `fk_bom_raw_material`
        FOREIGN KEY (`raw_material_id`) REFERENCES `raw_materials` (`id`)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT `fk_bom_created_by`
        FOREIGN KEY (`created_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE RESTRICT,
    CONSTRAINT `fk_bom_updated_by`
        FOREIGN KEY (`updated_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE RESTRICT,
    CONSTRAINT `chk_bom_qty_positive`
        CHECK (`quantity_per_unit` > 0),
    CONSTRAINT `chk_bom_wastage_range`
        CHECK (`wastage_pct` >= 0 AND `wastage_pct` <= 100)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Bill of Materials linking products to required fabrics and trims';

-- -----------------------------------------------------------------------------
-- 5. Table: purchase_orders
-- Tracks inbound replenishment orders for raw materials from suppliers.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `purchase_orders` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `po_number` VARCHAR(40) NOT NULL,
    `supplier_id` BIGINT UNSIGNED NOT NULL,
    `raw_material_id` BIGINT UNSIGNED NOT NULL,
    `quantity_ordered` DECIMAL(12, 3) NOT NULL,
    `quantity_received` DECIMAL(12, 3) NOT NULL DEFAULT 0.000,
    `unit_cost` DECIMAL(12, 2) NOT NULL,
    `total_cost` DECIMAL(14, 2)
        GENERATED ALWAYS AS (ROUND(`quantity_ordered` * `unit_cost`, 2)) STORED NOT NULL,
    `order_date` DATE NOT NULL,
    `expected_delivery_date` DATE NOT NULL,
    `received_date` DATE NULL DEFAULT NULL,
    `status` ENUM('draft', 'ordered', 'partially_received', 'received', 'cancelled') NOT NULL DEFAULT 'ordered',
    `notes` TEXT NULL,
    `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
    `updated_by` BIGINT UNSIGNED NULL DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_po_number` (`po_number`),
    KEY `idx_po_status_expected` (`status`, `expected_delivery_date`),
    KEY `idx_po_supplier` (`supplier_id`),
    KEY `idx_po_material` (`raw_material_id`),
    KEY `idx_po_created_by` (`created_by`),
    KEY `idx_po_updated_by` (`updated_by`),

    CONSTRAINT `fk_po_supplier`
        FOREIGN KEY (`supplier_id`) REFERENCES `suppliers` (`id`)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT `fk_po_raw_material`
        FOREIGN KEY (`raw_material_id`) REFERENCES `raw_materials` (`id`)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT `fk_po_created_by`
        FOREIGN KEY (`created_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE RESTRICT,
    CONSTRAINT `fk_po_updated_by`
        FOREIGN KEY (`updated_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE RESTRICT,
    CONSTRAINT `chk_po_number_nonempty`
        CHECK (CHAR_LENGTH(TRIM(`po_number`)) >= 2),
    CONSTRAINT `chk_po_qty_ordered_pos`
        CHECK (`quantity_ordered` > 0),
    CONSTRAINT `chk_po_qty_received_range`
        CHECK (`quantity_received` >= 0 AND `quantity_received` <= `quantity_ordered`),
    CONSTRAINT `chk_po_unit_cost_nonneg`
        CHECK (`unit_cost` >= 0),
    CONSTRAINT `chk_po_delivery_after_order`
        CHECK (`expected_delivery_date` >= `order_date`)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Inbound supplier purchase orders for raw material replenishment';

-- -----------------------------------------------------------------------------
-- 6. Table: customer_orders
-- Customer/production orders governed by strict deadlines and fulfillment status.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `customer_orders` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `order_number` VARCHAR(40) NOT NULL,
    `customer_name` VARCHAR(150) NOT NULL,
    `customer_phone` VARCHAR(32) NULL DEFAULT NULL,
    `customer_email` VARCHAR(160) NULL DEFAULT NULL,
    `order_date` DATE NOT NULL,
    `due_date` DATE NOT NULL COMMENT 'Strict order fulfillment deadline',
    `due_time` TIME NULL DEFAULT NULL COMMENT 'Optional strict cutoff time on due_date',
    `priority` ENUM('low', 'normal', 'high', 'urgent') NOT NULL DEFAULT 'normal',
    `status` ENUM('pending', 'in_production', 'ready', 'shipped', 'delivered', 'cancelled') NOT NULL DEFAULT 'pending',
    `total_amount` DECIMAL(14, 2) NOT NULL DEFAULT 0.00,
    `bom_deducted` TINYINT(1) NOT NULL DEFAULT 0 COMMENT '1 once BOM raw materials are allocated/deducted',
    `fulfilled_at` DATETIME NULL DEFAULT NULL,
    `notes` TEXT NULL,
    `assigned_to` BIGINT UNSIGNED NULL DEFAULT NULL,
    `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
    `updated_by` BIGINT UNSIGNED NULL DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_customer_orders_number` (`order_number`),
    KEY `idx_orders_deadline_status` (`status`, `due_date`, `priority`),
    KEY `idx_orders_due_date` (`due_date`),
    KEY `idx_orders_assigned` (`assigned_to`, `status`),
    KEY `idx_orders_customer` (`customer_name`),
    KEY `idx_orders_created_by` (`created_by`),
    KEY `idx_orders_updated_by` (`updated_by`),

    CONSTRAINT `fk_orders_assigned_to`
        FOREIGN KEY (`assigned_to`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE RESTRICT,
    CONSTRAINT `fk_orders_created_by`
        FOREIGN KEY (`created_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE RESTRICT,
    CONSTRAINT `fk_orders_updated_by`
        FOREIGN KEY (`updated_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE RESTRICT,
    CONSTRAINT `chk_orders_number_nonempty`
        CHECK (CHAR_LENGTH(TRIM(`order_number`)) >= 2),
    CONSTRAINT `chk_orders_customer_nonempty`
        CHECK (CHAR_LENGTH(TRIM(`customer_name`)) >= 1),
    CONSTRAINT `chk_orders_due_after_order`
        CHECK (`due_date` >= `order_date`),
    CONSTRAINT `chk_orders_total_nonneg`
        CHECK (`total_amount` >= 0),
    CONSTRAINT `chk_orders_bom_deducted`
        CHECK (`bom_deducted` IN (0, 1))
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Customer orders with strict deadlines, priorities, and BOM allocation state';

-- -----------------------------------------------------------------------------
-- 7. Table: order_items
-- Line items belonging to customer_orders referencing finished products.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `order_items` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `order_id` BIGINT UNSIGNED NOT NULL,
    `product_id` BIGINT UNSIGNED NOT NULL,
    `quantity` INT UNSIGNED NOT NULL,
    `unit_price` DECIMAL(12, 2) NOT NULL COMMENT 'Price snapshot at order creation',
    `line_total` DECIMAL(14, 2)
        GENERATED ALWAYS AS (ROUND(`quantity` * `unit_price`, 2)) STORED NOT NULL,
    `notes` VARCHAR(255) NULL DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_order_items_order_product` (`order_id`, `product_id`),
    KEY `idx_order_items_product` (`product_id`),

    CONSTRAINT `fk_order_items_order`
        FOREIGN KEY (`order_id`) REFERENCES `customer_orders` (`id`)
        ON DELETE CASCADE ON UPDATE RESTRICT,
    CONSTRAINT `fk_order_items_product`
        FOREIGN KEY (`product_id`) REFERENCES `products` (`id`)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT `chk_order_items_qty_pos`
        CHECK (`quantity` > 0),
    CONSTRAINT `chk_order_items_price_nonneg`
        CHECK (`unit_price` >= 0)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Line items linking customer orders to finished products';

-- -----------------------------------------------------------------------------
-- 8. Table: sales_history
-- Time-series sales ledger powering Pandas/NumPy demand forecasting & charts.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `sales_history` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `product_id` BIGINT UNSIGNED NOT NULL,
    `order_id` BIGINT UNSIGNED NULL DEFAULT NULL,
    `sale_date` DATE NOT NULL,
    `quantity_sold` INT UNSIGNED NOT NULL,
    `unit_price` DECIMAL(12, 2) NOT NULL,
    `total_revenue` DECIMAL(14, 2)
        GENERATED ALWAYS AS (ROUND(`quantity_sold` * `unit_price`, 2)) STORED NOT NULL,
    `sales_channel` ENUM('direct', 'wholesale', 'retail', 'online', 'custom_order') NOT NULL DEFAULT 'direct',
    `notes` VARCHAR(255) NULL DEFAULT NULL,
    `recorded_by` BIGINT UNSIGNED NULL DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (`id`),
    KEY `idx_sales_product_date` (`product_id`, `sale_date`),
    KEY `idx_sales_date` (`sale_date`),
    KEY `idx_sales_order` (`order_id`),
    KEY `idx_sales_recorded_by` (`recorded_by`),

    CONSTRAINT `fk_sales_product`
        FOREIGN KEY (`product_id`) REFERENCES `products` (`id`)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT `fk_sales_order`
        FOREIGN KEY (`order_id`) REFERENCES `customer_orders` (`id`)
        ON DELETE SET NULL ON UPDATE RESTRICT,
    CONSTRAINT `fk_sales_recorded_by`
        FOREIGN KEY (`recorded_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE RESTRICT,
    CONSTRAINT `chk_sales_qty_pos`
        CHECK (`quantity_sold` > 0),
    CONSTRAINT `chk_sales_price_nonneg`
        CHECK (`unit_price` >= 0)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci
  COMMENT='Historical daily unit sales for Pandas/NumPy demand forecasting';
