-- Cumulative FreeRADIUS counters are stored by NAS/session so duplicate and
-- out-of-order Interim-Update/Stop packets cannot debit a user's allowance
-- more than once. Keep this aligned with database/schema.sql.
CREATE TABLE IF NOT EXISTS `radius_usage_sessions` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `nas_identity` VARCHAR(256) NOT NULL,
  `acct_session_id` VARCHAR(128) NOT NULL,
  `session_generation` BIGINT UNSIGNED NOT NULL DEFAULT 1,
  `username` VARCHAR(128) NULL,
  `mac_address` VARCHAR(50) NULL,
  `input_octets` BIGINT UNSIGNED NOT NULL DEFAULT 0,
  `output_octets` BIGINT UNSIGNED NOT NULL DEFAULT 0,
  `last_accounting_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `ended_at` DATETIME NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_radius_session` (`nas_identity`, `acct_session_id`),
  KEY `idx_radius_session_mac` (`mac_address`),
  KEY `idx_radius_session_username` (`username`),
  KEY `idx_radius_session_lifecycle` (`ended_at`, `last_accounting_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
