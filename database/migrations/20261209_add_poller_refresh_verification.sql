-- Tracks explicit proof from a router that can authenticate with its staged
-- polling credential. Authentication alone must not promote pending secrets.
ALTER TABLE router_credentials
  ADD COLUMN IF NOT EXISTS pending_verified_at TIMESTAMP NULL;
