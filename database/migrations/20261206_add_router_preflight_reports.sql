CREATE TABLE IF NOT EXISTS router_preflight_reports (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    diagnostic_id VARCHAR(48) NOT NULL,
    serial_number VARCHAR(128) NOT NULL,
    router_identity VARCHAR(128) NULL,
    model VARCHAR(128) NULL,
    routeros_version VARCHAR(64) NULL,
    status VARCHAR(16) NOT NULL,
    failed_check VARCHAR(160) NULL,
    checks_summary VARCHAR(512) NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_router_preflight_diagnostic_id (diagnostic_id),
    KEY idx_router_preflight_serial_created (serial_number, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
