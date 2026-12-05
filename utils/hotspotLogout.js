const mikrotikService = require('./mikrotik');
const { normalizeRouterId } = require('./routerIdentity');

function normalizeClientIP(value) {
    return String(value || '').trim().replace(/^::ffff:/i, '').toLowerCase();
}

function currentPortalIdentity(req) {
    const portalSession = req.session;
    const ip = normalizeClientIP(req.ip);
    if (!portalSession || !ip || portalSession.portalIdentityVerified !== true ||
        normalizeClientIP(portalSession.portalClientIP) !== ip) {
        return null;
    }

    const mac = String(portalSession.mac || '').trim().toUpperCase().replace(/-/g, ':');
    if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(mac)) return null;

    let routerID;
    try {
        routerID = normalizeRouterId(portalSession.routerID);
    } catch (_) {
        return null;
    }
    if (!routerID) return null;

    return {
        mac,
        routerID,
        clientIP: req.ip
    };
}

/**
 * End the web session, and best-effort disconnect only the verified current
 * portal device. Account-level historical MAC/router fields are never targets.
 */
async function logoutHotspotSession(req, res, message = 'Logged out successfully') {
    let routerDisconnectStatus = 'not_attempted';
    const identity = currentPortalIdentity(req);

    if (identity) {
        try {
            const removed = await mikrotikService.removeUserFromRouter(
                identity.mac,
                identity.routerID,
                identity.clientIP
            );
            routerDisconnectStatus = removed === true ? 'disconnected' : 'unknown';
        } catch (_) {
            routerDisconnectStatus = 'unknown';
            console.warn('[hotspot-logout] Current router session could not be verified during logout');
        }
    }

    if (!req.session || typeof req.session.destroy !== 'function') {
        return res.status(500).json({ success: false, error: 'Logout failed' });
    }

    req.session.destroy((error) => {
        if (error) {
            console.error('[hotspot-logout] Web session destruction failed');
            return res.status(500).json({ success: false, error: 'Logout failed' });
        }
        res.clearCookie('hotbando.sid', { path: '/', httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' || process.env.COOKIE_SECURE === 'true' });
        return res.json({ success: true, message, routerDisconnectStatus });
    });
}

module.exports = { logoutHotspotSession, currentPortalIdentity };
