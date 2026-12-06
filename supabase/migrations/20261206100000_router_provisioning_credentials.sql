-- Owner-issued, single-use router enrollment and per-router credentials.
-- Tokens are represented only by SHA-256 hashes. The independent config MAC
-- key is encrypted using the existing ENCRYPTION_KEY at rest.

CREATE TABLE IF NOT EXISTS router_provisioning_sessions (
  session_id UUID PRIMARY KEY,
  owner_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  target_router_id VARCHAR(50) NULL REFERENCES mikrotiks(router_id) ON DELETE CASCADE,
  target_serial_normalized VARCHAR(100) NOT NULL,
  secret_hash CHAR(64) NOT NULL UNIQUE,
  state VARCHAR(20) NOT NULL DEFAULT 'issued'
    CHECK (state IN ('issued', 'consumed', 'expired', 'revoked', 'failed')),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expires_at TIMESTAMP NOT NULL,
  consumed_at TIMESTAMP NULL,
  revoked_at TIMESTAMP NULL,
  failed_at TIMESTAMP NULL,
  router_id VARCHAR(50) NULL REFERENCES mikrotiks(router_id) ON DELETE SET NULL,
  CHECK (expires_at > created_at),
  CHECK ((state <> 'consumed') OR consumed_at IS NOT NULL)
);

CREATE UNIQUE INDEX IF NOT EXISTS router_provisioning_one_issued_per_serial
  ON router_provisioning_sessions (target_serial_normalized)
  WHERE state = 'issued';
CREATE INDEX IF NOT EXISTS router_provisioning_owner_created
  ON router_provisioning_sessions (owner_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS router_provisioning_expiry
  ON router_provisioning_sessions (expires_at)
  WHERE state = 'issued';

CREATE TABLE IF NOT EXISTS router_credentials (
  router_id VARCHAR(50) PRIMARY KEY REFERENCES mikrotiks(router_id) ON DELETE CASCADE,
  heartbeat_token_hash CHAR(64) NOT NULL,
  heartbeat_token_encrypted TEXT NOT NULL,
  poll_token_hash CHAR(64) NOT NULL,
  poll_token_encrypted TEXT NOT NULL,
  management_token_hash CHAR(64) NOT NULL,
  management_token_encrypted TEXT NOT NULL,
  config_mac_key_encrypted TEXT NOT NULL,
  pending_heartbeat_token_hash CHAR(64) NULL,
  pending_heartbeat_token_encrypted TEXT NULL,
  pending_poll_token_hash CHAR(64) NULL,
  pending_poll_token_encrypted TEXT NULL,
  pending_management_token_hash CHAR(64) NULL,
  pending_management_token_encrypted TEXT NULL,
  pending_config_mac_key_encrypted TEXT NULL,
  pending_expires_at TIMESTAMP NULL,
  generation INTEGER NOT NULL DEFAULT 1,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  rotated_at TIMESTAMP NULL,
  revoked_at TIMESTAMP NULL,
  CHECK ((pending_heartbeat_token_hash IS NULL AND pending_heartbeat_token_encrypted IS NULL
          AND pending_poll_token_hash IS NULL AND pending_poll_token_encrypted IS NULL
          AND pending_management_token_hash IS NULL AND pending_management_token_encrypted IS NULL
          AND pending_config_mac_key_encrypted IS NULL
          AND pending_expires_at IS NULL)
      OR (pending_heartbeat_token_hash IS NOT NULL AND pending_heartbeat_token_encrypted IS NOT NULL
          AND pending_poll_token_hash IS NOT NULL AND pending_poll_token_encrypted IS NOT NULL
          AND pending_management_token_hash IS NOT NULL AND pending_management_token_encrypted IS NOT NULL
          AND pending_config_mac_key_encrypted IS NOT NULL
          AND pending_expires_at IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS router_credentials_revoked
  ON router_credentials (revoked_at) WHERE revoked_at IS NOT NULL;
