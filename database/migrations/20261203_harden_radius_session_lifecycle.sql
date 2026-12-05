-- MySQL 8.0 compatible and repeatable. Inspect information_schema before each DDL.
DELIMITER $$
DROP PROCEDURE IF EXISTS hb_radius_add_column$$
CREATE PROCEDURE hb_radius_add_column(IN p_table VARCHAR(64), IN p_column VARCHAR(64), IN p_definition TEXT)
BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.TABLES
                 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = p_table) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Required table is missing for RADIUS migration';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = p_table AND COLUMN_NAME = p_column) THEN
    SET @hb_ddl = CONCAT('ALTER TABLE `', p_table, '` ADD COLUMN ', p_definition);
    PREPARE hb_stmt FROM @hb_ddl;
    EXECUTE hb_stmt;
    DEALLOCATE PREPARE hb_stmt;
  END IF;
END$$

DROP PROCEDURE IF EXISTS hb_radius_add_index$$
CREATE PROCEDURE hb_radius_add_index(IN p_table VARCHAR(64), IN p_index VARCHAR(64), IN p_columns TEXT, IN p_unique TINYINT, IN p_definition TEXT)
BEGIN
  DECLARE v_count INT DEFAULT 0;
  DECLARE v_columns TEXT DEFAULT NULL;
  DECLARE v_non_unique INT DEFAULT NULL;
  IF NOT EXISTS (SELECT 1 FROM information_schema.TABLES
                 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = p_table) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Required table is missing for RADIUS migration';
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

DROP PROCEDURE IF EXISTS hb_radius_widen_nas_identity$$
CREATE PROCEDURE hb_radius_widen_nas_identity()
BEGIN
  DECLARE v_length INT DEFAULT NULL;
  SELECT CHARACTER_MAXIMUM_LENGTH INTO v_length FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'radius_usage_sessions' AND COLUMN_NAME = 'nas_identity';
  IF v_length IS NULL THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'radius_usage_sessions.nas_identity is missing';
  ELSEIF v_length < 256 THEN
    ALTER TABLE `radius_usage_sessions` MODIFY COLUMN `nas_identity` VARCHAR(256) NOT NULL;
  END IF;
END$$
DELIMITER ;

CALL hb_radius_add_column('user_connection_logs', 'nas_identity', '`nas_identity` VARCHAR(256) NULL AFTER `ip_address`');
CALL hb_radius_add_column('user_connection_logs', 'acct_session_id', '`acct_session_id` VARCHAR(128) NULL AFTER `nas_identity`');
CALL hb_radius_add_column('user_connection_logs', 'session_generation', '`session_generation` BIGINT UNSIGNED NOT NULL DEFAULT 1 AFTER `acct_session_id`');
CALL hb_radius_add_column('radius_usage_sessions', 'session_generation', '`session_generation` BIGINT UNSIGNED NOT NULL DEFAULT 1 AFTER `acct_session_id`');
CALL hb_radius_add_column('radius_usage_sessions', 'ended_at', '`ended_at` DATETIME NULL AFTER `last_accounting_at`');

-- Widen only when the old column definition is narrower than the new identity.
CALL hb_radius_widen_nas_identity();

CALL hb_radius_add_index('radius_usage_sessions', 'idx_radius_session_lifecycle', 'ended_at,last_accounting_at', 0, 'INDEX `idx_radius_session_lifecycle` (`ended_at`, `last_accounting_at`)');

-- Replace the first implementation's NAS/session/action key so a safely
-- recognized reuse of an Acct-Session-Id receives its own generation record.
SET @schema_name = DATABASE();
SET @has_log_session_key = (
  SELECT COUNT(*) FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA = @schema_name
    AND TABLE_NAME = 'user_connection_logs'
    AND INDEX_NAME = 'uniq_radius_log_session_action'
);
SET @log_key_columns = (
  SELECT GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX)
  FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA = @schema_name AND TABLE_NAME = 'user_connection_logs'
    AND INDEX_NAME = 'uniq_radius_log_session_action'
);
SET @ddl = IF(
  @has_log_session_key > 0 AND @log_key_columns <> 'nas_identity,acct_session_id,session_generation,action',
  'ALTER TABLE `user_connection_logs` DROP INDEX `uniq_radius_log_session_action`',
  'SELECT 1'
);
PREPARE radius_log_drop_stmt FROM @ddl;
EXECUTE radius_log_drop_stmt;
DEALLOCATE PREPARE radius_log_drop_stmt;

SET @has_log_session_key = (
  SELECT COUNT(*) FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA = @schema_name
    AND TABLE_NAME = 'user_connection_logs'
    AND INDEX_NAME = 'uniq_radius_log_session_action'
);
SET @ddl = IF(
  @has_log_session_key = 0,
  'ALTER TABLE `user_connection_logs` ADD UNIQUE KEY `uniq_radius_log_session_action` (`nas_identity`, `acct_session_id`, `session_generation`, `action`)',
  'SELECT 1'
);
PREPARE radius_log_add_stmt FROM @ddl;
EXECUTE radius_log_add_stmt;
DEALLOCATE PREPARE radius_log_add_stmt;

DROP PROCEDURE IF EXISTS hb_radius_add_index;
DROP PROCEDURE IF EXISTS hb_radius_add_column;
DROP PROCEDURE IF EXISTS hb_radius_widen_nas_identity;
