-- Record authenticated router polling separately from heartbeat and provisioning.
-- PostgreSQL/Supabase: idempotent for projects with partial migration history.
ALTER TABLE mikrotiks
  ADD COLUMN IF NOT EXISTS last_poll_at TIMESTAMP NULL;
