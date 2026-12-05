// routes/hotspotApi.js
const express = require('express');
const router = express.Router();
const db = require('../config/database');
const hotspotController = require('../controllers/hotspotController');
const mikrotikService = require('../utils/mikrotik');
const { getRealClientMAC, getRealSSID, formatRemainingTime } = hotspotController.helpers;
const { collectRouterCandidates, assessPortalRouter } = require('../utils/portalRouterIdentity');
const { authRateLimit } = require('../middleware/security');
const { fulfillOrder } = require('../services/paymentFulfillment');
const { logoutHotspotSession } = require('../utils/hotspotLogout');

// Dashboard-poll fulfillment guard: once this process has tried to fulfill a
// given order reference we never retry it here (the webhook, status poll and
// reconciler all remain recovery paths). Prevents hammering the DB every 15s.
const dashboardFulfillmentAttempts = new Set();

function publicSessionUser(user) {
    if (!user) return null;
    const {
        password, reset_token, reset_token_expiry, verification_code,
        mac_address, last_router_id, ip_address, ...safe
    } = user;
    return safe;
}

function normalizeClientIP(value) {
    return String(value || '').trim().replace(/^::ffff:/i, '').toLowerCase();
}

// Establish device session (mirrors GET /hotspot)
router.get('/session', async (req, res) => {
    try {
        // Remove legacy account binding fields from the browser session view.
        // Current device identity lives only in the verified portal fields.
        if (req.session.hotbando_user) {
            req.session.hotbando_user = publicSessionUser(req.session.hotbando_user);
        }
        // Accept the x-router-id header the controller already supports, while
        // preserving query/session precedence for existing portal clients.
        const sameVerifiedClient = req.session.portalIdentityVerified === true &&
            normalizeClientIP(req.session.portalClientIP) === normalizeClientIP(req.ip);
        const requestCandidates = collectRouterCandidates({ query: req.query, headers: req.headers });
        const candidates = requestCandidates.length > 0
            ? requestCandidates
            : (sameVerifiedClient ? collectRouterCandidates({ session: req.session }) : []);

        // Only accept a router that is actually registered. A stale or
        // fabricated id (ROUTER_DEFAULT) must never overwrite a valid session.
        let registeredRouter = null;
        for (const candidateRouter of candidates) {
            try {
                const [routers] = await db.execute(
                    `SELECT m.id, m.router_id, m.router_name, m.status, m.ssid, m.latitude, m.longitude,
                            COALESCE(l.name, m.router_name, 'Tanzania') AS location
                     FROM mikrotiks m
                     LEFT JOIN locations l ON m.location_id = l.id
                     WHERE m.router_id = ? AND m.is_active = 1`,
                    [candidateRouter]
                );
                if (routers.length > 0) {
                    registeredRouter = routers[0];
                    break;
                }
            } catch (_) {}
        }

        const reportedMac = getRealClientMAC(req) || (sameVerifiedClient ? req.session.mac : null) || null;
        let observedMac = null;
        if (registeredRouter) {
            try {
                observedMac = await mikrotikService.resolveClientMAC(registeredRouter.router_id, req.ip);
            } catch (_) {
                observedMac = null;
            }
        }
        const reportedNormalized = reportedMac ? String(reportedMac).replace(/[^a-f\d]/gi, '').toLowerCase() : null;
        const observedNormalized = observedMac ? String(observedMac).replace(/[^a-f\d]/gi, '').toLowerCase() : null;
        const mac = observedNormalized && (!reportedNormalized || reportedNormalized === observedNormalized)
            ? observedMac
            : null;
        const ssidshow = getRealSSID(req);
        const location = registeredRouter
            ? registeredRouter.location
            : (req.session.location || 'Tanzania');

        const identityVerified = !!(registeredRouter && mac);
        req.session.mac = identityVerified ? mac : null;
        req.session.routerID = registeredRouter ? registeredRouter.router_id : null;
        req.session.ssidshow = ssidshow || req.session.ssidshow;
        req.session.location = location;
        // Default (non-strict) mode preserves the existing `!!registeredRouter`
        // behavior. Strict eligibility is prepared for owner-controlled rollout.
        req.session.onWifi = identityVerified && assessPortalRouter(registeredRouter).onWifi;
        req.session.clientIP = req.ip;
        req.session.portalClientIP = identityVerified ? normalizeClientIP(req.ip) : null;
        req.session.portalIdentityVerified = identityVerified;
        req.session.userAgent = req.headers['user-agent'];

        res.json({
            mac: req.session.mac || '',
            routerID: req.session.routerID || '',
            ssidshow: req.session.ssidshow || '',
            location: req.session.location || '',
            onWifi: req.session.onWifi,
            registeredRouter,
            identityStatus: identityVerified ? 'verified' : (registeredRouter ? 'unavailable' : 'unverified'),
            user: publicSessionUser(req.session.hotbando_user)
        });
    } catch (error) {
        console.error('❌ API session error:', error);
        res.status(500).json({ error: 'Imeshindikana kuweka kikao.' });
    }
});

// Login / register / voucher / ads delegate to controller (JSON-aware)
// Strict rate limit on auth endpoints: 5 attempts per 15 min per IP
router.post('/login', authRateLimit, hotspotController.loginUser);
router.post('/register', authRateLimit, hotspotController.register);
router.post('/connect', requireWifi, hotspotController.connect);
router.post('/disconnect', requireWifi, hotspotController.disconnect);
router.get('/device-status', hotspotController.getDeviceStatus);
router.post('/voucher', requireWifi, hotspotController.voucher);
router.post('/voucher/redeem', requireWifi, hotspotController.voucher);
router.get('/get-ad', requireWifi, hotspotController.getAd);
router.get('/ads/random', requireWifi, hotspotController.getAd);
router.get('/ads-list', requireWifi, hotspotController.getAdsList);
router.post('/complete-ad', requireWifi, hotspotController.completeAd);
router.post('/ads/complete', requireWifi, hotspotController.completeAd);

// Active internet packages for the subscribe page
router.get('/packages', async (req, res) => {
    try {
        const [packages] = await db.execute(
            'SELECT id, name, description, price, duration_hours FROM packages WHERE is_active = 1 ORDER BY duration_hours ASC'
        );
        res.json({ packages });
    } catch (error) {
        console.error('❌ API packages error:', error);
        res.status(500).json({ error: 'Imeshindikana kupata kifurushi.' });
    }
});

// Middleware: require WiFi connection from registered MikroTik
async function requireWifi(req, res, next) {
    const samePortalClient = req.session.portalIdentityVerified === true &&
        req.session.onWifi === true &&
        normalizeClientIP(req.session.portalClientIP) === normalizeClientIP(req.ip) &&
        req.session.routerID && req.session.mac;
    if (!samePortalClient) {
        req.session.onWifi = false;
        req.session.portalIdentityVerified = false;
        req.session.portalClientIP = null;
        req.session.routerID = null;
        req.session.mac = null;
        console.log(`[WiFi] ✗ User ${req.session.hotbando_user?.id || 'unknown'} not on WiFi`);
        return res.status(403).json({
            error: 'Please connect to HotBando WiFi first.',
            onWifi: false,
            redirectTo: '/hotspot',
            debug: {
                hasSession: !!req.session.hotbando_user,
                hasCurrentRouter: !!req.session.routerID,
                hasCurrentDevice: !!req.session.mac
            }
        });
    }
    next();
}

// JSON dashboard data
router.get('/dashboard', requireWifi, async (req, res) => {
    if (!req.session.hotbando_user) {
        return res.status(401).json({ error: 'Umelazimika kuingia kwenye akaunti yako.' });
    }

    try {
        const [freshUsers] = await db.execute(
            'SELECT * FROM users WHERE id = ?',
            [req.session.hotbando_user.id]
        );
        if (freshUsers.length === 0) {
            return res.status(401).json({ error: 'Akaunti haipatikani.' });
        }
        req.session.hotbando_user = publicSessionUser(freshUsers[0]);
        let user = req.session.hotbando_user;
        const now = new Date();
        // Fallback: try to activate recent successful payment if no active package
        if (user?.id) {
            try {
                let usageUntilCheck = user.usage_until ? new Date(user.usage_until) : null;
                if (usageUntilCheck && isNaN(usageUntilCheck.getTime())) usageUntilCheck = null;
                const hasActiveCheck = usageUntilCheck ? now < usageUntilCheck : false;
                if (!hasActiveCheck && Number(user.free_bytes || 0) <= 0) {
                    const [txs] = await db.execute(
                        "SELECT order_reference, amount, extra_data, processed FROM clickpesa_transactions WHERE user_id = ? AND purpose = 'package_purchase' AND status IN ('SUCCESS','SETTLED','COMPLETED') ORDER BY id DESC LIMIT 1",
                        [user.id]
                    );
                    if (txs.length && !txs[0].processed && !dashboardFulfillmentAttempts.has(txs[0].order_reference)) {
                        dashboardFulfillmentAttempts.add(txs[0].order_reference);
                        try {
                            // fulfillOrder runs in its OWN transaction and connects
                            // the device to the router AFTER commit, so an
                            // unreachable router can no longer freeze this poll.
                            await fulfillOrder(txs[0].order_reference, { amount: txs[0].amount, currency: 'TZS' });
                            const [freshUsers2] = await db.execute('SELECT * FROM users WHERE id = ?', [user.id]);
                            if (freshUsers2.length) {
                                req.session.hotbando_user = publicSessionUser(freshUsers2[0]);
                                user = req.session.hotbando_user;
                            }
                        } catch (e) {}
                    }
                }
            } catch (e) {}
        }
        let usageUntil = user.usage_until ? new Date(user.usage_until) : null;
        if (usageUntil && isNaN(usageUntil.getTime())) usageUntil = null;
        const isActive = usageUntil ? now < usageUntil : false;
        const remainingSeconds = isActive && usageUntil ? Math.max(0, (usageUntil - now) / 1000) : 0;
        const freeMB = Number(user.free_bytes || 0) / (1024 * 1024);

        const [todayViews] = await db.execute(
            'SELECT COUNT(*) as count FROM ad_views WHERE user_id = ? AND DATE(created_at) = CURDATE()',
            [user.id]
        );

        const [adLimitSetting] = await db.execute(
            'SELECT setting_value FROM system_settings WHERE setting_key = "daily_ad_limit"'
        );
        const dailyAdLimit = adLimitSetting.length > 0 ? parseInt(adLimitSetting[0].setting_value) : 8;

        const adsWatchedToday = todayViews[0].count;
        const adsRemaining = Math.max(0, dailyAdLimit - adsWatchedToday);

        const macAddr = req.session.portalIdentityVerified ? req.session.mac : null;
        const routerId = req.session.portalIdentityVerified ? req.session.routerID : null;
        const paidBytesRemaining = Number(user.paid_bytes_remaining || 0);
        const paidDataLimitBytes = Number(user.paid_data_limit_bytes || 0);
        const paidMB = paidBytesRemaining > 0 ? (paidBytesRemaining / (1024 * 1024)).toFixed(2) : (paidDataLimitBytes > 0 ? (paidDataLimitBytes / (1024 * 1024)).toFixed(2) : 'Unlimited');
        res.json({
            user: {
                id: user.id,
                name: user.name,
                phone_number: user.phone_number,
                package: user.package,
                moneyspent: user.moneyspent,
                free_bytes: user.free_bytes,
                paid_bytes_remaining: paidBytesRemaining,
                paid_data_limit_bytes: paidDataLimitBytes,
                usage_start: user.usage_start,
                usage_until: user.usage_until,
                mac_address: macAddr,
                last_router_id: routerId
            },
            location: req.session.location,
            routerID: routerId,
            ssidshow: req.session.ssidshow,
            mac: macAddr || '00:00:00:00:00:00',
            mac_address: macAddr,
            last_router_id: routerId,
            clientIP: req.session.clientIP || req.ip,
            isActive,
            remainingSeconds: Math.round(remainingSeconds),
            remainingTime: formatRemainingTime(remainingSeconds),
            freeMB: freeMB.toFixed(2),
            paidMB: paidMB,
            paidBytesRemaining: paidBytesRemaining,
            paidDataLimitBytes: paidDataLimitBytes,
            adsWatchedToday,
            adsRemaining,
            dailyAdLimit,
            canWatchAds: adsRemaining > 0,
            routerStatus: routerId ? 'registered' : 'registered',
            connectedUsers: null,
            routerMessage: 'Umeunganishwa kwenye mtandao wa HotBando.'
        });
    } catch (error) {
        console.error('❌ API dashboard error:', error);
        res.status(500).json({ error: 'Imeshindikana kupata taarifa za akaunti.' });
    }
});

// Data usage endpoint (for real-time usage polling)
router.get('/usage', requireWifi, async (req, res) => {
    const user = req.session.hotbando_user;
    if (!user) {
        return res.status(401).json({ error: 'Umelazimika kuingia kwenye akaunti yako.' });
    }
    try {
        const [users] = await db.execute(
            'SELECT free_bytes, paid_bytes_remaining, paid_data_limit_bytes, usage_until, moneyspent, package FROM users WHERE id = ?',
            [user.id]
        );
        if (users.length === 0) {
            return res.status(404).json({ error: 'Akaunti haipatikani.' });
        }
        const fresh = users[0];
        req.session.hotbando_user = { ...req.session.hotbando_user, ...fresh };
        const now = new Date();
        let usageUntil = fresh.usage_until ? new Date(fresh.usage_until) : null;
        if (usageUntil && isNaN(usageUntil.getTime())) usageUntil = null;
        const isActive = usageUntil ? now < usageUntil : false;
        const remainingSeconds = isActive && usageUntil ? Math.max(0, (usageUntil - now) / 1000) : 0;
        const paidBytesRemaining = Number(fresh.paid_bytes_remaining || 0);
        const paidDataLimitBytes = Number(fresh.paid_data_limit_bytes || 0);
        res.json({
            freeMB: (Number(fresh.free_bytes || 0) / (1024 * 1024)).toFixed(2),
            free_bytes: fresh.free_bytes || 0,
            paidMB: paidBytesRemaining > 0 ? (paidBytesRemaining / (1024 * 1024)).toFixed(2) : (paidDataLimitBytes > 0 ? (paidDataLimitBytes / (1024 * 1024)).toFixed(2) : 'Unlimited'),
            paidBytesRemaining: paidBytesRemaining,
            paidDataLimitBytes: paidDataLimitBytes,
            isActive,
            remainingSeconds: Math.round(remainingSeconds),
            remainingTime: formatRemainingTime(remainingSeconds),
            package: fresh.package,
            moneyspent: fresh.moneyspent
        });
    } catch (error) {
        console.error('❌ API usage error:', error);
        res.status(500).json({ error: 'Imeshindikana kupata matumizi.' });
    }
});

// Payment confirmations and failures remain available after the checkout modal closes.
router.get('/notifications', async (req, res) => {
    const user = req.session.hotbando_user;
    if (!user?.id) return res.status(401).json({ error: 'Umelazimika kuingia kwenye akaunti yako.' });
    try {
        const [rows] = await db.execute(
            `SELECT id, notification_type, title, message, action_url, action_text, is_read, created_at
             FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 10`,
            [user.id]
        );
        res.json({ notifications: rows });
    } catch (error) {
        console.error('Hotspot notifications error:', error);
        res.status(500).json({ error: 'Imeshindikana kupata ujumbe.' });
    }
});

router.post('/notifications/read', async (req, res) => {
    const user = req.session.hotbando_user;
    if (!user?.id) return res.status(401).json({ error: 'Umelazimika kuingia kwenye akaunti yako.' });
    try {
        await db.execute(
            'UPDATE notifications SET is_read = 1, read_at = COALESCE(read_at, NOW()) WHERE user_id = ? AND is_read = 0',
            [user.id]
        );
        res.json({ success: true });
    } catch (error) {
        console.error('Hotspot mark notifications read error:', error);
        res.status(500).json({ error: 'Imeshindikana kusasisha notifications.' });
    }
});

// Logout (JSON)
router.get('/logout', async (req, res) => {
    return logoutHotspotSession(req, res);
});

// CAPTIVE PORTAL DETECTION ENDPOINTS
router.get('/captive/generate_204', (req, res) => {
  if (!req.session.hotbando_user) {
    return res.status(200).send();
  }
  res.status(204).send();
});

router.get('/captive/ncsi.txt', (req, res) => {
  if (!req.session.hotbando_user) {
    return res.status(200).send('Microsoft NCSI');
  }
  res.status(204).send();
});

router.get('/captive/hotspotdetect.html', (req, res) => {
  if (!req.session.hotbando_user) {
    return res.status(200).send('<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>');
  }
  res.status(204).send();
});

router.get('/captive/status', (req, res) => {
  const user = req.session.hotbando_user;
  res.json({
    authenticated: !!user,
    user: user ? { id: user.id, name: user.name, phone: user.phone_number } : null,
    timestamp: new Date().toISOString()
  });
});

router.post('/logout', async (req, res) => {
    return logoutHotspotSession(req, res);
});

module.exports = router;
