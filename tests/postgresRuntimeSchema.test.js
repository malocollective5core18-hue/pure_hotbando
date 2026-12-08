const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const initialSchema = fs.readFileSync(path.join(root, 'database/schema.postgres.sql'), 'utf8');
const supabaseInitial = fs.readFileSync(path.join(root, 'supabase/migrations/20261205000000_initial_schema.sql'), 'utf8');
const runtimeMigration = fs.readFileSync(path.join(root, 'supabase/migrations/20261205100000_runtime_scheduler_columns.sql'), 'utf8');
const routerPollMigration = fs.readFileSync(path.join(root, 'supabase/migrations/20261208100000_router_poll_evidence.sql'), 'utf8');
const pollerRefreshMigration = fs.readFileSync(path.join(root, 'supabase/migrations/20261209100000_poller_refresh_verification.sql'), 'utf8');

describe('PostgreSQL runtime schema contract', () => {
    test('fresh schema and Supabase bootstrap match and provide the ad lifecycle columns', () => {
        expect(supabaseInitial).toBe(initialSchema);
        const ads = initialSchema.match(/CREATE TABLE IF NOT EXISTS "ads" \(([\s\S]*?)\n\);/i)?.[1] || '';
        for (const column of ['duration_options', 'category_id', 'expires_at', 'deleted_at', 'deleted_by', 'delete_reason']) {
            expect(ads).toMatch(new RegExp(`"${column}"`));
        }
    });

    test('fresh schema and additive migration contain payout worker fields', () => {
        const withdrawals = initialSchema.match(/CREATE TABLE IF NOT EXISTS "reseller_withdrawals" \(([\s\S]*?)\n\);/i)?.[1] || '';
        for (const column of ['fee', 'payout_amount', 'attempts', 'requested_at', 'order_reference', 'provider_ref', 'sent_at', 'last_error']) {
            expect(withdrawals).toMatch(new RegExp(`"${column}"`));
            expect(runtimeMigration).toMatch(new RegExp(`ADD COLUMN IF NOT EXISTS ${column}`));
        }
    });

    test('poller refresh verification is present in fresh schema and additive Supabase migration', () => {
        expect(initialSchema).toMatch(/pending_verified_at TIMESTAMP NULL/);
        expect(pollerRefreshMigration).toMatch(/ADD COLUMN IF NOT EXISTS pending_verified_at TIMESTAMP NULL/i);
    });

    test('upgrade preserves historical withdrawals without inventing provider order references', () => {
        expect(runtimeMigration).toMatch(/SET payout_amount = amount - fee\s+WHERE payout_amount IS NULL/i);
        expect(runtimeMigration).toMatch(/SET requested_at = created_at\s+WHERE requested_at IS NULL/i);
        expect(runtimeMigration).not.toMatch(/UPDATE reseller_withdrawals\s+SET order_reference/i);
    });

    test('router poll evidence exists in fresh PostgreSQL schema and an idempotent upgrade migration', () => {
        expect(initialSchema).toMatch(/"last_poll_at" TIMESTAMP NULL/);
        expect(routerPollMigration).toMatch(/ALTER TABLE mikrotiks\s+ADD COLUMN IF NOT EXISTS last_poll_at TIMESTAMP NULL/i);
    });
});
