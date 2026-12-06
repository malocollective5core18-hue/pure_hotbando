const express = require('express');
const crypto = require('crypto');
const router = express.Router();
const { adminAuth } = require('../middleware/authMiddleware');
const sessions = require('../services/routerProvisioningSessions');
const credentials = require('../services/routerCredentials');
const { generateBootstrapScript, generateWaitScript } = require('../utils/routerProvision');
const logger = require('../utils/logger');
const { rateLimit } = require('../middleware/security');

router.use(adminAuth);
router.use((_req, res, next) => { res.set('Cache-Control', 'no-store, private'); next(); });
const ownerProvisionLimit = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 20,
    key: (req) => `router-provision-owner:${req.user?.id || 'unknown'}`
});

function ownerContext(req) {
    return { ownerId: req.user?.id, isSuperAdmin: req.user?.role === 'super_admin' };
}

router.get('/sessions', async (req, res) => {
    try {
        const items = await sessions.listSessions({ ...ownerContext(req), limit: req.query.limit });
        res.set('Cache-Control', 'no-store, private').json({ success: true, sessions: items });
    } catch (error) {
        logger.error('Router enrollment session listing failed', { message: error.message });
        res.status(500).json({ success: false, message: 'Unable to load provisioning sessions' });
    }
});

router.post('/sessions', ownerProvisionLimit, async (req, res) => {
    try {
        const serialNumber = String(req.body?.serialNumber || req.body?.serial_number || '').trim();
        const result = await sessions.createSession({
            ...ownerContext(req), serialNumber,
            requestId: req.requestId,
            routerId: req.body?.routerId || req.body?.router_id || null
        });
        const script = generateBootstrapScript({
            registrationSecret: result.secret,
            expectedSerial: serialNumber,
            targetRouterId: result.routerId || '',
            sessionId: result.sessionId
        });
        res.set('Cache-Control', 'no-store, private').set('Pragma', 'no-cache');
        res.status(201).json({
            success: true,
            session: {
                sessionId: result.sessionId,
                serialNumber: result.serialNumber,
                routerId: result.routerId,
                createdAt: result.createdAt,
                expiresAt: result.expiresAt
            },
            secret: result.secret,
            bootstrapScript: script
        });
    } catch (error) {
        const errorId = `HB-ERR-${crypto.randomUUID()}`;
        const diagnostic = {
            errorId,
            requestId: req.requestId || null,
            code: error.code || (error instanceof TypeError ? 'INVALID_ENROLLMENT_REQUEST' : 'PROVISIONING_SESSION_CREATE_FAILED'),
            message: error.message,
            operation: error.operation || null
        };
        logger.error('Router enrollment session creation failed', {
            ...diagnostic,
            ownerId: req.user?.id,
            detail: error.detail,
            hint: error.hint,
            table: error.table,
            column: error.column,
            constraint: error.constraint,
            stack: error.stack
        });
        if (error instanceof TypeError) {
            return res.status(400).json({ success: false, message: error.message, error_id: errorId, request_id: req.requestId || null });
        }
        const knownConflict = /already enrolled|already has an active enrollment|ambiguous|generated concurrently|resolve the duplicate/i.test(error.message || '');
        if (knownConflict) {
            return res.status(409).json({ success: false, message: error.message, error_id: errorId, request_id: req.requestId || null });
        }
        res.status(503).json({
            success: false,
            message: 'Unable to create provisioning session right now',
            error_id: errorId,
            request_id: req.requestId || null,
            diagnostic
        });
    }
});

router.post('/sessions/:sessionId/revoke', ownerProvisionLimit, async (req, res) => {
    try {
        const revoked = await sessions.revokeSession({ sessionId: req.params.sessionId, ...ownerContext(req) });
        res.set('Cache-Control', 'no-store').json({ success: true, revoked });
    } catch (error) {
        logger.warn('Router enrollment session revocation failed', { message: error.message, ownerId: req.user?.id });
        res.status(400).json({ success: false, message: 'Unable to revoke provisioning session' });
    }
});

router.post('/routers/:routerId/rotate', ownerProvisionLimit, async (req, res) => {
    try {
        const { credentialSet, expiresAt, router: target } = await credentials.createPendingRotation(req.params.routerId);
        const bootstrapScript = generateWaitScript({
            routerID: target.router_id,
            routerName: target.router_name || target.router_id,
            assignedIp: target.wireguard_ip || '',
            credentials: credentialSet
        });
        res.set('Cache-Control', 'no-store, private').set('Pragma', 'no-cache');
        res.json({ success: true, routerId: target.router_id, expiresAt, bootstrapScript });
    } catch (error) {
        logger.warn('Router credential rotation request failed', { routerId: req.params.routerId, message: error.message, ownerId: req.user?.id });
        res.status(409).json({ success: false, message: 'Unable to rotate router credentials' });
    }
});

module.exports = router;
