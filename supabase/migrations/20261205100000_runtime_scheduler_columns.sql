-- Add fields required by the active ad lifecycle and reseller payout workers.
-- Safe for existing deployments: columns are additive, and no payment/order
-- references are invented for old withdrawal rows.

ALTER TABLE ads
  ADD COLUMN IF NOT EXISTS duration_options VARCHAR(16),
  ADD COLUMN IF NOT EXISTS category_id INTEGER,
  ADD COLUMN IF NOT EXISTS expires_at TIMESTAMP NULL,
  ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMP NULL,
  ADD COLUMN IF NOT EXISTS deleted_by INTEGER NULL,
  ADD COLUMN IF NOT EXISTS delete_reason TEXT NULL;

CREATE INDEX IF NOT EXISTS ads_idx_expires_at ON ads (expires_at);
CREATE INDEX IF NOT EXISTS ads_idx_deleted_at ON ads (deleted_at);

ALTER TABLE reseller_withdrawals
  ADD COLUMN IF NOT EXISTS fee DECIMAL(10, 2) NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS payout_amount DECIMAL(10, 2),
  ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS requested_at TIMESTAMP NULL,
  ADD COLUMN IF NOT EXISTS order_reference VARCHAR(64) NULL,
  ADD COLUMN IF NOT EXISTS provider_ref VARCHAR(64) NULL,
  ADD COLUMN IF NOT EXISTS sent_at TIMESTAMP NULL,
  ADD COLUMN IF NOT EXISTS last_error TEXT NULL;

-- Preserve existing withdrawal records and leave them ineligible for provider
-- payouts unless they already have an explicit order reference.
UPDATE reseller_withdrawals
SET payout_amount = amount - fee
WHERE payout_amount IS NULL;

UPDATE reseller_withdrawals
SET requested_at = created_at
WHERE requested_at IS NULL;

CREATE INDEX IF NOT EXISTS reseller_withdrawals_idx_order_reference
  ON reseller_withdrawals (order_reference);
CREATE INDEX IF NOT EXISTS reseller_withdrawals_idx_sent_at
  ON reseller_withdrawals (sent_at);
