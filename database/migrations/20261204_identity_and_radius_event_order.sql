-- MySQL 8.0 migration for stable physical router identity and ordered
-- FreeRADIUS event handling. Safe to rerun; all ALTERs check metadata first.
DELIMITER $$
DROP PROCEDURE IF EXISTS hb_20261204_add_column$$
CREATE PROCEDURE hb_20261204_add_column(IN p_table VARCHAR(64), IN p_column VARCHAR(64), IN p_definition TEXT)
BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = p_table) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Required table is missing for identity/RADIUS migration';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = p_table AND COLUMN_NAME = p_column) THEN
    SET @hb_ddl = CONCAT('ALTER TABLE `', p_table, '` ADD COLUMN ', p_definition);
    PREPARE hb_stmt FROM @hb_ddl;
    EXECUTE hb_stmt;
    DEALLOCATE PREPARE hb_stmt;
  END IF;
END$$

DROP PROCEDURE IF EXISTS hb_20261204_add_index$$
CREATE PROCEDURE hb_20261204_add_index(IN p_table VARCHAR(64), IN p_index VARCHAR(64), IN p_columns TEXT, IN p_unique TINYINT, IN p_definition TEXT)
BEGIN
  DECLARE v_count INT DEFAULT 0;
  DECLARE v_columns TEXT DEFAULT NULL;
  DECLARE v_non_unique INT DEFAULT NULL;
  IF NOT EXISTS (SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = p_table) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Required table is missing for identity/RADIUS migration';
  END IF;
  SELECT COUNT(*), GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX), MIN(NON_UNIQUE)
  INTO v_count, v_columns, v_non_unique
  FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = p_table AND INDEX_NAME = p_index;
  IF v_count > 0 AND (v_columns <> p_columns OR v_non_unique <> IF(p_unique, 0, 1)) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Existing index has a conflicting definition; manual review required';
  END IF;
  IF v_count = 0 THEN
    SET @hb_ddl = CONCAT('ALTER TABLE `', p_table, '` ADD ', p_definition);
    PREPARE hb_stmt FROM @hb_ddl;
    EXECUTE hb_stmt;
    DEALLOCATE PREPARE hb_stmt;
  END IF;
END$$

DROP PROCEDURE IF EXISTS hb_20261204_check_router_serials$$
CREATE PROCEDURE hb_20261204_check_router_serials()
BEGIN
  IF EXISTS (
    SELECT 1 FROM `mikrotiks`
    WHERE `serial_number_normalized` IS NOT NULL
    GROUP BY `serial_number_normalized` HAVING COUNT(*) > 1
  ) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Duplicate physical router serials exist; resolve ownership conflicts before migration';
  END IF;
END$$
DELIMITER ;

CALL hb_20261204_add_column('mikrotiks', 'serial_number_normalized', '`serial_number_normalized` VARCHAR(100) GENERATED ALWAYS AS (NULLIF(UPPER(REGEXP_REPLACE(`serial_number`, ''[^A-Za-z0-9_-]'', '''')), '''')) STORED');
CALL hb_20261204_check_router_serials();
CALL hb_20261204_add_index('mikrotiks', 'uq_mikrotiks_serial_normalized', 'serial_number_normalized', 1, 'UNIQUE KEY `uq_mikrotiks_serial_normalized` (`serial_number_normalized`)');

CALL hb_20261204_add_column('radius_usage_sessions', 'user_id', '`user_id` INT NULL AFTER `username`');
CALL hb_20261204_add_column('radius_usage_sessions', 'started_event_timestamp', '`started_event_timestamp` BIGINT UNSIGNED NULL AFTER `ended_at`');
CALL hb_20261204_add_column('radius_usage_sessions', 'last_event_timestamp', '`last_event_timestamp` BIGINT UNSIGNED NULL AFTER `started_event_timestamp`');
CALL hb_20261204_add_column('radius_usage_sessions', 'last_event_status', '`last_event_status` VARCHAR(16) NULL AFTER `last_event_timestamp`');
CALL hb_20261204_add_column('radius_usage_sessions', 'last_event_input_octets', '`last_event_input_octets` BIGINT UNSIGNED NOT NULL DEFAULT 0 AFTER `last_event_status`');
CALL hb_20261204_add_column('radius_usage_sessions', 'last_event_output_octets', '`last_event_output_octets` BIGINT UNSIGNED NOT NULL DEFAULT 0 AFTER `last_event_input_octets`');

DROP PROCEDURE hb_20261204_check_router_serials;
DROP PROCEDURE hb_20261204_add_index;
DROP PROCEDURE hb_20261204_add_column;
