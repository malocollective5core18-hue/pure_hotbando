-- Marks a staged poll credential as verified before explicit activation.
ALTER TABLE router_credentials
  ADD COLUMN IF NOT EXISTS pending_verified_at TIMESTAMP NULL;
