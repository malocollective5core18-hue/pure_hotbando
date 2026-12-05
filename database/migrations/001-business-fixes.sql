-- ============================================================================
-- HotBando migration 001 — business-model fixes
-- Applies to: fresh installs (mirrored in database/schema.sql) + live DBs
-- Run: mysql hotbando < database/migrations/001-business-fixes.sql
-- Safe to re-run: each ALTER is guarded by a column-existence check.
-- ============================================================================

DELIMITER $$

DROP PROCEDURE IF EXISTS hb_add_column$$
CREATE PROCEDURE hb_add_column(
    IN tbl VARCHAR(64), IN col VARCHAR(64), IN ddl TEXT
)
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = tbl
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Required table is missing for business migration';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = tbl AND COLUMN_NAME = col
    ) THEN
        SET @q = CONCAT('ALTER TABLE `', tbl, '` ADD COLUMN ', ddl);
        PREPARE stmt FROM @q;
        EXECUTE stmt;
        DEALLOCATE PREPARE stmt;
    END IF;
END$$

DROP PROCEDURE IF EXISTS hb_add_index$$
CREATE PROCEDURE hb_add_index(IN tbl VARCHAR(64), IN idx VARCHAR(64), IN expected_columns TEXT, IN is_unique TINYINT, IN ddl TEXT)
BEGIN
    DECLARE found_count INT DEFAULT 0;
    DECLARE found_columns TEXT DEFAULT NULL;
    DECLARE found_non_unique INT DEFAULT NULL;
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = tbl
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Required table is missing for business migration';
    END IF;
    SELECT COUNT(*), GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX), MIN(NON_UNIQUE)
      INTO found_count, found_columns, found_non_unique
      FROM information_schema.STATISTICS
     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = tbl AND INDEX_NAME = idx;
    IF found_count > 0 AND (found_columns <> expected_columns OR found_non_unique <> IF(is_unique, 0, 1)) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Existing business migration index has a conflicting definition';
    END IF;
    IF found_count = 0 THEN
        SET @q = CONCAT('ALTER TABLE `', tbl, '` ADD ', ddl);
        PREPARE stmt FROM @q;
        EXECUTE stmt;
        DEALLOCATE PREPARE stmt;
    END IF;
END$$

DROP PROCEDURE IF EXISTS hb_require_column$$
CREATE PROCEDURE hb_require_column(IN tbl VARCHAR(64), IN col VARCHAR(64))
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.TABLES
                   WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = tbl)
       OR NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                      WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = tbl AND COLUMN_NAME = col) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Required business migration column is missing';
    END IF;
END$$

DELIMITER ;

-- 1. payments.package_id — purchase verification + revenue attribution
CALL hb_add_column('payments', 'package_id', '`package_id` INT NULL AFTER `user_id`');
CALL hb_add_index('payments', 'idx_package', 'package_id', 0, 'KEY `idx_package` (`package_id`)');

-- 1b. payments.activated — atomic claim so one payment extends time exactly once
CALL hb_add_column('payments', 'activated', '`activated` TINYINT(1) NOT NULL DEFAULT 0');

-- 2. user_connection_logs.bytes_charged — legacy marker; byte deduction is handled by FreeRADIUS Perl
CALL hb_add_column('user_connection_logs', 'bytes_charged', '`bytes_charged` TINYINT(1) NOT NULL DEFAULT 0');

-- 2b. user_connection_logs.action — allow connect_failed (written by mikrotik.js)
CALL hb_require_column('user_connection_logs', 'action');
SET @has_cf_value = (SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'user_connection_logs'
      AND COLUMN_NAME = 'action' AND COLUMN_TYPE LIKE '%connect_failed%');
SET @q2 = IF(@has_cf_value = 0,
    'ALTER TABLE `user_connection_logs` MODIFY `action` ENUM(''connect'',''disconnect'',''timeout'',''kicked'',''error'',''connect_failed'') NOT NULL',
    'SELECT 1');
PREPARE stmt2 FROM @q2;
EXECUTE stmt2;
DEALLOCATE PREPARE stmt2;

-- 2c. payment_requests.payment_method — allow pesapal (used by paymentController)
CALL hb_require_column('payment_requests', 'payment_method');
SET @has_pp_value = (SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'payment_requests'
      AND COLUMN_NAME = 'payment_method' AND COLUMN_TYPE LIKE '%pesapal%');
SET @qpp = IF(@has_pp_value = 0,
    'ALTER TABLE `payment_requests` MODIFY `payment_method` ENUM(''mpesa'',''tigopesa'',''airtelmoney'',''pesapal'') NOT NULL',
    'SELECT 1');
PREPARE stmtpp FROM @qpp;
EXECUTE stmtpp;
DEALLOCATE PREPARE stmtpp;

-- 3. resellers tier/commission/sales columns (referenced by business.js + tier endpoint)
CALL hb_add_column('resellers', 'tier', "`tier` VARCHAR(20) NOT NULL DEFAULT 'bronze'");
CALL hb_add_column('resellers', 'commission_rate', '`commission_rate` DECIMAL(5,2) NOT NULL DEFAULT 10.00');
CALL hb_add_column('resellers', 'total_vouchers_sold', '`total_vouchers_sold` INT NOT NULL DEFAULT 0');

-- 3b. reseller_withdrawals — align live DBs (older schema) with repo schema:
-- request records need owner + payout details, not just reseller_id/amount.
CALL hb_add_column('reseller_withdrawals', 'user_id', '`user_id` INT NULL AFTER `reseller_id`');
CALL hb_add_column('reseller_withdrawals', 'payment_method', '`payment_method` VARCHAR(50) NULL AFTER `amount`');
CALL hb_require_column('reseller_withdrawals', 'payment_method');
SET @pm_is_enum = (SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'reseller_withdrawals'
      AND COLUMN_NAME = 'payment_method' AND COLUMN_TYPE LIKE 'enum%');
SET @qpm = IF(@pm_is_enum > 0,
    'ALTER TABLE `reseller_withdrawals` MODIFY `payment_method` VARCHAR(50) NULL DEFAULT ''mobile_money''',
    'SELECT 1');
PREPARE stmtpm FROM @qpm;
EXECUTE stmtpm;
DEALLOCATE PREPARE stmtpm;
CALL hb_add_column('reseller_withdrawals', 'payment_phone', '`payment_phone` VARCHAR(20) NULL AFTER `payment_method`');
CALL hb_add_column('reseller_withdrawals', 'processed_by', '`processed_by` INT NULL');
CALL hb_add_column('reseller_withdrawals', 'notes', '`notes` TEXT NULL');
CALL hb_add_column('reseller_withdrawals', 'created_at', '`created_at` DATETIME DEFAULT CURRENT_TIMESTAMP');

DROP PROCEDURE IF EXISTS hb_add_column;
DROP PROCEDURE IF EXISTS hb_add_index;
DROP PROCEDURE IF EXISTS hb_require_column;

-- 4. Canonical package spelling: MWEZI 1 (matches UI + seed-comprehensive)
UPDATE `packages` SET `name` = 'MWEZI 1' WHERE `name` = 'MWEEZI 1';

-- 5. Backfill users.package: numeric ids -> package names
UPDATE `users` SET `package` = CASE `package`
    WHEN '1' THEN 'MASAA 6'
    WHEN '2' THEN 'MASAA 24'
    WHEN '3' THEN 'WIKI 1'
    WHEN '4' THEN 'MWEZI 1'
    ELSE `package` END
WHERE `package` IN ('1','2','3','4');
