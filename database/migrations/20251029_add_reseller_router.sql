DELIMITER $$
DROP PROCEDURE IF EXISTS hb_20251029_add_reseller_column$$
CREATE PROCEDURE hb_20251029_add_reseller_column(IN p_column VARCHAR(64), IN p_definition TEXT)
BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'resellers') THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Required table resellers is missing';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'resellers' AND COLUMN_NAME = p_column) THEN
    SET @hb_ddl = CONCAT('ALTER TABLE `resellers` ADD COLUMN ', p_definition);
    PREPARE hb_stmt FROM @hb_ddl;
    EXECUTE hb_stmt;
    DEALLOCATE PREPARE hb_stmt;
  END IF;
END$$
CALL hb_20251029_add_reseller_column('router_id', '`router_id` INT NULL AFTER `user_id`')$$
CALL hb_20251029_add_reseller_column('location_id', '`location_id` INT NULL AFTER `router_id`')$$
DROP PROCEDURE hb_20251029_add_reseller_column$$
DELIMITER ;
