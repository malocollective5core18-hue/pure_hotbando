const express = require('express');
const crypto = require('crypto');
const router = express.Router();
const { adminAuth } = require('../middleware/authMiddleware');
const sessions = require('../services/routerProvisioningSessions');
const credentials = require('../services/routerCredentials');
const { generateBootstrapScript, generateRegistrationScript, generateWaitScript, generateRouterPostRegistrationCheckScript } = require('../utils/routerProvision');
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
            preparationToken: result.preparationToken,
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
            preparationScript: script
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

router.get('/sessions/:sessionId/preparation-script', ownerProvisionLimit, async (req, res) => {
    try {
        const session = await sessions.getPreparationCredential({ sessionId: req.params.sessionId, ...ownerContext(req) });
        const script = generateBootstrapScript({ sessionId: session.sessionId, preparationToken: session.preparationToken });
        res.set('Cache-Control', 'no-store, private').set('Pragma', 'no-cache')
            .json({ success: true, script, serialNumber: session.serialNumber, preparationVerified: session.preparationVerified });
    } catch (error) {
        logger.warn('Router preparation script request failed', {
            requestId: req.requestId || null, sessionId: req.params.sessionId, ownerId: req.user?.id,
            message: error.message
        });
        res.status(409).json({ success: false, message: 'This preparation step is no longer available; revoke the session and create a new one' });
    }
});

router.get('/sessions/:sessionId/registration-script', ownerProvisionLimit, async (req, res) => {
    try {
        const session = await sessions.getRegistrationCredential({ sessionId: req.params.sessionId, ...ownerContext(req) });
        const script = generateRegistrationScript({
            sessionId: session.sessionId,
            registrationSecret: session.registrationSecret,
            expectedSerial: session.serialNumber
        });
        res.set('Cache-Control', 'no-store, private').set('Pragma', 'no-cache')
            .json({ success: true, script, sessionId: session.sessionId, serialNumber: session.serialNumber });
    } catch (error) {
        logger.warn('Router registration step requested before preparation was verified', {
            requestId: req.requestId || null, sessionId: req.params.sessionId, ownerId: req.user?.id,
            message: error.message
        });
        res.status(409).json({ success: false, message: 'Complete and verify Step 1 before requesting Step 2' });
    }
});

router.get('/sessions/:sessionId/verification', async (req, res) => {
    try {
        const verification = await sessions.getRegistrationVerification({ sessionId: req.params.sessionId, ...ownerContext(req) });
        return res.set('Cache-Control', 'no-store, private').json({ success: true, verification });
    } catch (error) {
        const status = error.message === 'Enrollment session not found' ? 404 : 500;
        logger.error('Router registration verification lookup failed', {
            requestId: req.requestId || null, sessionId: req.params.sessionId,
            ownerId: req.user?.id, message: error.message
        });
        return res.status(status).json({ success: false, message: 'Unable to verify router registration' });
    }
});

router.get('/sessions/:sessionId/pending-script', ownerProvisionLimit, async (req, res) => {
    try {
        const verification = await sessions.getRegistrationVerification({ sessionId: req.params.sessionId, ...ownerContext(req) });
        if (!verification.registration_verified || !['pending', 'configuring'].includes(verification.setup_status)) return res.status(409).json({ success: false, message: 'Pending router recovery is unavailable for this state' });
        const credentialSet = await credentials.getRouterCredentialSet(verification.router_id);
        if (!credentialSet) return res.status(409).json({ success: false, message: 'Router credentials are unavailable; revoke and re-enroll the router' });
        const script = generateWaitScript({
            routerID: verification.router_id,
            routerName: verification.router_name || verification.router_id,
            assignedIp: verification.wireguard_ip || '',
            credentials: credentialSet
        });
        res.set('Cache-Control', 'no-store, private').set('Pragma', 'no-cache')
            .json({ success: true, script, routerId: verification.router_id });
    } catch (error) {
        logger.error('Pending router script recovery failed', {
            requestId: req.requestId || null, sessionId: req.params.sessionId, ownerId: req.user?.id, message: error.message
        });
        res.status(500).json({ success: false, message: 'Unable to recover the pending router script' });
    }
});

router.get('/sessions/:sessionId/diagnostics-script', ownerProvisionLimit, async (req, res) => {
    try {
        const verification = await sessions.getRegistrationVerification({ sessionId: req.params.sessionId, ...ownerContext(req) });
        if (!verification.registration_verified || !verification.router_id) {
            return res.status(409).json({ success: false, message: 'Verify router registration before requesting the read-only diagnostic script' });
        }
        const script = generateRouterPostRegistrationCheckScript({
            routerID: verification.router_id,
            assignedIp: verification.wireguard_ip
        });
        return res.set('Cache-Control', 'no-store, private').set('Pragma', 'no-cache')
            .json({ success: true, script, routerId: verification.router_id, readOnly: true });
    } catch (error) {
        logger.error('Router post-registration diagnostic script generation failed', {
            requestId: req.requestId || null, sessionId: req.params.sessionId,
            ownerId: req.user?.id, message: error.message
        });
        return res.status(500).json({ success: false, message: 'Unable to generate the router diagnostic script' });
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
        const { expiresAt, router: target } = await credentials.createPendingRotation(req.params.routerId);
        res.set('Cache-Control', 'no-store, private').set('Pragma', 'no-cache');
        res.json({ success: true, routerId: target.router_id, expiresAt, state: 'staged' });
    } catch (error) {
        logger.warn('Router credential rotation request failed', { routerId: req.params.routerId, message: error.message, ownerId: req.user?.id });
        res.status(409).json({ success: false, message: 'Unable to rotate router credentials' });
    }
});

module.exports = router;
