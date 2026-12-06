-- Additive state for independently verifiable MikroTik enrollment steps.
-- Existing sessions keep the new columns NULL; new sessions populate them.
ALTER TABLE mikrotiks ADD COLUMN IF NOT EXISTS last_heartbeat_at TIMESTAMP NULL;

ALTER TABLE router_provisioning_sessions
  ADD COLUMN IF NOT EXISTS secret_encrypted TEXT NULL,
  ADD COLUMN IF NOT EXISTS preparation_token_hash CHAR(64) NULL,
  ADD COLUMN IF NOT EXISTS preparation_token_encrypted TEXT NULL,
  ADD COLUMN IF NOT EXISTS preparation_verified_at TIMESTAMP NULL,
  ADD COLUMN IF NOT EXISTS preparation_serial_normalized VARCHAR(100) NULL,
  ADD COLUMN IF NOT EXISTS preparation_identity VARCHAR(255) NULL,
  ADD COLUMN IF NOT EXISTS preparation_model VARCHAR(255) NULL,
  ADD COLUMN IF NOT EXISTS preparation_firmware_version VARCHAR(100) NULL,
  ADD COLUMN IF NOT EXISTS preparation_routeros_version VARCHAR(100) NULL,
  ADD COLUMN IF NOT EXISTS registration_received_at TIMESTAMP NULL,
  ADD COLUMN IF NOT EXISTS registration_verified_at TIMESTAMP NULL;

CREATE INDEX IF NOT EXISTS router_provisioning_preparation_token
  ON router_provisioning_sessions (preparation_token_hash)
  WHERE preparation_token_hash IS NOT NULL;
