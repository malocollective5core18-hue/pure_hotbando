/**
 * Background scheduler — disconnects expired package users from MikroTik
 * and enforces ad timing. Runs every 60 seconds.
 */

const db = require('../config/database');
const mikrotikService = require('./mikrotik');
const { purgeExpiredAds } = require('./adPolicy');
const { processWithdrawalPayouts } = require('../services/withdrawalPayouts');
const { reconcilePayments } = require('../services/paymentReconciler');

class ExpiryScheduler {
    constructor() {
        this.running = false;
        this.interval = null;
        this.lastRadiusCleanupAt = 0;
    }

    start(intervalMs = 60000) {
        if (this.interval) return;
        this.interval = setInterval(() => this.tick(), intervalMs);
        console.log(`⏰ Expiry scheduler started (every ${intervalMs / 1000}s)`);
    }

    stop() {
        if (this.interval) {
            clearInterval(this.interval);
            this.interval = null;
        }
    }

    async tick() {
        if (this.running) return;
        this.running = true;

        try {
            await this.disconnectExpiredUsers();
        } catch (err) {
            console.error('⚠️ Expiry scheduler error:', err.message);
        }
        try {
            await this.cleanupRadiusUsageSessions();
        } catch (err) {
            console.error('⚠️ RADIUS session cleanup error:', err.message);
        }
        try {
            await purgeExpiredAds();
        } catch (err) {
            console.error('⚠️ Ad purge error:', err.message);
        }
        try {
            await reconcilePayments();
        } catch (err) {
            console.error('⚠️ Payment reconciliation error:', err.message);
        }
        try {
            await processWithdrawalPayouts();
        } catch (err) {
            console.error('⚠️ Withdrawal payout error:', err.message);
        } finally {
            this.running = false;
        }
    }

    /**
     * Find all users whose package has expired and disconnect them from MikroTik.
     * Also deactivates their hotspot session on the router.
     */
    async disconnectExpiredUsers() {
        try {
            // Find users who have a paid package (not free tier) that has expired
            // and are still marked with a future usage_until OR have an active MikroTik session
            // Purchases store usage_until from the app clock (local time), so the
            // exact expiry check is done in JavaScript. SQL only narrows candidates.
            const [candidates] = await db.execute(`
                SELECT id, name, phone_number, mac_address, last_router_id, usage_until, package
                FROM users
                WHERE role = 'customer'
                  AND is_active = 1
                  AND package != 'KARIBU HOT BANDO'
                  AND usage_until IS NOT NULL
                  AND usage_until < DATE_ADD(NOW(), INTERVAL 1 DAY)
            `);
            const expiredUsers = candidates.filter(u => new Date(u.usage_until) < new Date());

            if (expiredUsers.length === 0) return;

            console.log(`⏰ Found ${expiredUsers.length} expired package user(s)`);

            for (const user of expiredUsers) {
                // Always reset the DB grant, even when the router is
                // unreachable or MAC/router is unknown (no silent survivors).
                if (user.mac_address && user.last_router_id) {
                    try {
                        const conn = await mikrotikService.getRouterConnection(user.last_router_id);

                        // Find and remove the user's active hotspot session
                        const sessions = await conn.write('/ip/hotspot/active/print', [
                            `?mac-address=${user.mac_address}`
                        ]);

                        if (sessions.length > 0) {
                            for (const session of sessions) {
                                await conn.write('/ip/hotspot/active/remove', [
                                    `=.id=${session['.id']}`
                                ]);
                            }
                            console.log(`⏰ Disconnected expired user ${user.name} (${user.phone_number}) from ${user.last_router_id}`);
                        }
                    } catch (routerErr) {
                        console.warn(`⏰ Could not disconnect ${user.name} from ${user.last_router_id}: ${routerErr.message}`);
                    }
                }

                // Reset package to free tier
                await db.execute(
                    `UPDATE users SET package = 'KARIBU HOT BANDO', usage_until = NULL, usage_start = NULL, updated_at = NOW() WHERE id = ?`,
                    [user.id]
                );

                // Log the event (action must be in enum: connect/disconnect/timeout/kicked/error)
                try {
                    const [dbRouter] = await db.execute(
                        'SELECT id FROM mikrotiks WHERE router_id = ?',
                        [user.last_router_id]
                    );
                    if (dbRouter.length > 0) {
                        await db.execute(
                            'INSERT INTO user_connection_logs (mac_address, router_id, user_id, action, error_message) VALUES (?, ?, ?, "disconnect", "Package expired")',
                            [user.mac_address, dbRouter[0].id, user.id]
                        );
                    }
                } catch (_) {}
            }
        } catch (error) {
            console.error('⏰ Expiry check error:', error.message);
        }
    }

    /**
     * Mark sessions with no accounting traffic for 30 days as abandoned, then
     * retain closed rows for 400 days to deduplicate delayed/retried packets.
     */
    async cleanupRadiusUsageSessions() {
        const now = Date.now();
        if (now - this.lastRadiusCleanupAt < 24 * 60 * 60 * 1000) return;
        await db.execute(`
            UPDATE radius_usage_sessions
            SET ended_at = last_accounting_at
            WHERE ended_at IS NULL
              AND last_accounting_at < DATE_SUB(NOW(), INTERVAL 30 DAY)
        `);
        await db.execute(`
            DELETE FROM radius_usage_sessions
            WHERE ended_at IS NOT NULL
              AND ended_at < DATE_SUB(NOW(), INTERVAL 400 DAY)
        `);
        this.lastRadiusCleanupAt = now;
    }
}

module.exports = new ExpiryScheduler();
