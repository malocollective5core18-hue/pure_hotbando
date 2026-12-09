/**
 * Zero-Touch Router Provisioning — public endpoints a fresh MikroTik calls.
 *
 * Two-phase flow controlled by the OWNER:
 *
 *   POST /api/zero-touch/register   — router phones home; server registers it
 *                                     as PENDING (reserves WG IP + keys) and
 *                                     returns a light "wait & poll" script.
 *   POST /api/zero-touch/provision — serves approved configuration using a
 *                                     router-scoped polling credential.
 *   POST /api/zero-touch/heartbeat  — hourly check-in; server records liveness
 *                                     and can trigger config refresh.
 *
 * Enrollment uses owner-issued single-use secrets. Enrolled routers use
 * separate per-router heartbeat and polling credentials in POST bodies.
 */

const express = require('express');
const router = express.Router();
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { registerRouter, provisionRouter, createProvisioningPackage, generatePollerRefreshScript } = require('../utils/routerProvision');
const { httpStatusForIdentityError, isRouterIdentityError, normalizeSerial } = require('../utils/routerIdentity');
const { findRouterCredential, getPendingRotationSet, verifyPendingRotation, activatePendingRotation } = require('../services/routerCredentials');
const { hashToken } = require('../services/routerProvisioningSessions');
const enrollmentSessions = require('../services/routerProvisioningSessions');
const { rateLimit } = require('../middleware/security');
const { getPublicBaseUrl } = require('../utils/publicBaseUrl');
const db = require('../config/database');
const logger = require('../utils/logger');
const mikrotikService = require('../utils/mikrotik');
const wireguardService = require('../utils/wireguard');

// Base URL the routers themselves use to reach this server (proven by the
// heartbeat they already send every 2 minutes).
const REPAIR_SCRIPT_BASE_URL = getPublicBaseUrl();

// ── Remote repair delivery ─────────────────────────────────────────────────
// A file data/router-repairs/<ROUTER_ID>.rsc is applied to that router via the
// RouterOS API the next time it heartbeats. The file rename acts as a
// cross-process lock (PM2 cluster = several processes share this directory):
//   <id>.rsc       pending, will be applied on the next heartbeat
//   <id>.applying  locked while a process is applying it
//   <id>.applied   done (kept for audit)
//   <id>.failed    gave up after 3 attempts (kept for diagnosis)
const REPAIR_DIR = path.join(__dirname, '..', 'data', 'router-repairs');
const repairInFlight = new Set();
const MAX_REPAIR_ATTEMPTS = 3;

function repairFilePath(safeId, suffix) {
    return path.join(REPAIR_DIR, `${safeId}.${suffix}`);
}

// Lightweight per-router progress log (appended, capped) so the operator can
// see exactly where a remote repair is stuck without SSH access to the server.
function repairLog(safeId, msg) {
    try {
        const logPath = repairFilePath(safeId, 'log');
        let lines = [];
        try { lines = fs.readFileSync(logPath, 'utf8').split('\n').filter(Boolean); } catch (e) {}
        lines.push(`${new Date().toISOString()} ${msg}`);
        fs.writeFileSync(logPath, lines.slice(-30).join('\n') + '\n');
    } catch (e) { /* diagnostics must never break the repair */ }
}

function restorePendingRepair(safeId, reason) {
    const attemptsPath = repairFilePath(safeId, 'attempts');
    let attempts = 0;
    try { attempts = parseInt(String(fs.readFileSync(attemptsPath, 'utf8')).trim() || '0', 10) || 0; } catch (e) {}
    attempts += 1;
    try {
        fs.writeFileSync(repairFilePath(safeId, 'error'), `${new Date().toISOString()} attempt ${attempts}: ${reason}`);
        if (attempts >= MAX_REPAIR_ATTEMPTS) {
            fs.renameSync(repairFilePath(safeId, 'applying'), repairFilePath(safeId, 'failed'));
            logger.error('Router repair failed permanently', { router: safeId, attempts, reason });
        } else {
            fs.writeFileSync(attemptsPath, String(attempts));
            fs.renameSync(repairFilePath(safeId, 'applying'), repairFilePath(safeId, 'rsc'));
            logger.warn('Router repair failed, retrying on next heartbeat', { router: safeId, attempts, reason });
        }
    } catch (e) {
        logger.error('Router repair state update failed', { router: safeId, error: e.message });
    }
}

// One-time, short-lived repair bearer tokens. Only their hashes are stored on
// disk so any process sharing this directory can verify and atomically claim.

function issueRepairToken(safeId) {
    const token = crypto.randomBytes(24).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(token, 'utf8').digest('hex');
    fs.writeFileSync(
        repairFilePath(safeId, 'token'),
        JSON.stringify({ tokenHash, expires: Date.now() + 15 * 60 * 1000 }),
        { mode: 0o600 }
    );
    return token;
}

function findRepairToken(token) {
    const tokenHash = crypto.createHash('sha256').update(token, 'utf8').digest('hex');
    try {
        for (const name of fs.readdirSync(REPAIR_DIR)) {
            if (!name.endsWith('.token')) continue;
            const safeId = name.slice(0, -'.token'.length);
            let data = null;
            try { data = JSON.parse(fs.readFileSync(repairFilePath(safeId, 'token'), 'utf8')); } catch (e) { continue; }
            if (data && data.tokenHash === tokenHash) {
                if (data.expires < Date.now()) return null;
                // Claim before reading the script; unlink is atomic, so only
                // one process can accept this token under concurrent replay.
                try { fs.unlinkSync(repairFilePath(safeId, 'token')); }
                catch (e) { return null; }
                return safeId;
            }
        }
    } catch (e) { /* directory unreadable */ }
    return null;
}

// Fetch+import can legitimately take a while; never let it hang the state.
const REPAIR_APPLY_TIMEOUT_MS = 180000;

function withRepairTimeout(promise) {
    let timer;
    const timeout = new Promise((resolve) => {
        timer = setTimeout(() => resolve('timeout'), REPAIR_APPLY_TIMEOUT_MS);
        if (timer.unref) timer.unref();
    });
    return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

// Fire-and-forget so the heartbeat response never waits on a router repair.
function maybeApplyRouterRepair(routerID) {
    if (!routerID || repairInFlight.has(routerID)) return;
    const safeId = String(routerID).replace(/[^A-Za-z0-9._-]/g, '');
    if (!safeId || safeId.includes('..')) return;
    // Recover a stale lock: if a process died mid-apply the file stays at
    // .applying forever; anything older than 5 minutes goes back to pending.
    try {
        const lockPath = repairFilePath(safeId, 'applying');
        const st = fs.statSync(lockPath);
        if (Date.now() - st.mtimeMs > 5 * 60 * 1000) {
            fs.renameSync(lockPath, repairFilePath(safeId, 'rsc'));
            repairLog(safeId, `recovered stale lock after ${Math.round((Date.now() - st.mtimeMs) / 1000)}s`);
            logger.warn('Recovered stale router-repair lock', { router: safeId });
        }
    } catch (e) { /* no lock file, nothing to recover */ }
    let pendingExists = false;
    try { fs.statSync(repairFilePath(safeId, 'rsc')); pendingExists = true; } catch (e) { /* none pending */ }
    if (!pendingExists) return;
    try { fs.renameSync(repairFilePath(safeId, 'rsc'), repairFilePath(safeId, 'applying')); } catch (e) { return; }
    // fs.rename preserves mtime — and the tracked .rsc may be hours old — so
    // TOUCH the lock now, otherwise every heartbeat mistakes the fresh lock
    // for a stale one (> 5 min) and starts a duplicate apply.
    try { fs.utimesSync(repairFilePath(safeId, 'applying'), new Date(), new Date()); } catch (e) { /* mtime stays, harmless */ }
    repairInFlight.add(routerID);
    logger.info('Applying pending router repair', { router: safeId });
    repairLog(safeId, `apply start (attempt ${(() => { try { return String(parseInt(String(fs.readFileSync(repairFilePath(safeId, 'attempts'), 'utf8')).trim() || '0', 10) || 0) + 1; } catch (e) { return '1'; } })()})`);
    setImmediate(async () => {
        try {
            // The router downloads the script itself and imports it — avoids
            // the RouterOS API word-size limit on large =source= payloads.
            const token = issueRepairToken(safeId);
            const scriptUrl = `${REPAIR_SCRIPT_BASE_URL}/api/zero-touch/repair-script`;
            const outcome = await withRepairTimeout(
                mikrotikService.fetchAndImportScript(routerID, scriptUrl, 'hotbando-repair.rsc',
                    (m) => repairLog(safeId, m), `token=${token}`)
            );
            repairLog(safeId, `outcome=${outcome === true ? 'applied' : outcome === 'timeout' ? 'timeout' : 'failed'}`);
            if (outcome === true) {
                try { fs.unlinkSync(repairFilePath(safeId, 'attempts')); } catch (e) {}
                try { fs.unlinkSync(repairFilePath(safeId, 'error')); } catch (e) {}
                try { fs.renameSync(repairFilePath(safeId, 'applying'), repairFilePath(safeId, 'applied')); } catch (e) {}
                logger.info('Router repair applied successfully', { router: safeId });
            } else {
                restorePendingRepair(safeId, outcome === 'timeout' ? 'repair timed out' : 'apply returned false');
            }
        } catch (err) {
            repairLog(safeId, `exception: ${err.message}`);
            restorePendingRepair(safeId, err.message);
        } finally {
            repairInFlight.delete(routerID);
        }
    });
}

// Repair state only — no script contents, no credentials. Lets the operator
// (and monitoring) confirm that a pushed repair reached the router.
function routerRepairState(routerID) {
    const safeId = String(routerID || '').replace(/[^A-Za-z0-9._-]/g, '');
    if (!safeId || safeId.includes('..')) return { state: 'unknown' };
    let attempts = 0;
    try { attempts = parseInt(String(fs.readFileSync(repairFilePath(safeId, 'attempts'), 'utf8')).trim() || '0', 10) || 0; } catch (e) {}
    let lastError = null;
    try { lastError = String(fs.readFileSync(repairFilePath(safeId, 'error'), 'utf8')).trim() || null; } catch (e) {}
    let lastLog = null;
    try { lastLog = String(fs.readFileSync(repairFilePath(safeId, 'log'), 'utf8')).trim() || null; } catch (e) {}
    let applyingAgeSec;
    try {
        const st = fs.statSync(repairFilePath(safeId, 'applying'));
        applyingAgeSec = Math.round((Date.now() - st.mtimeMs) / 1000);
    } catch (e) { /* not applying */ }
    for (const state of ['applied', 'failed', 'applying', 'rsc']) {
        try {
            fs.statSync(repairFilePath(safeId, state));
            return {
                router: safeId, state,
                attempts: attempts || undefined,
                ...(applyingAgeSec !== undefined ? { applyingAgeSec } : {}),
                ...(lastError ? { lastError } : {}),
                ...(lastLog ? { lastLog } : {})
            };
        } catch (e) { /* try next */ }
    }
    return { router: safeId, state: 'none', ...(lastLog ? { lastLog } : {}) };
}


function sendRouterError(req, res, operation, error, options = {}) {
    const errorId = `HB-ERR-${crypto.randomUUID()}`;
    const requestId = req.requestId || null;
    const status = options.status || (isRouterIdentityError(error) && httpStatusForIdentityError(error)) || 500;
    const errorCode = options.errorCode || (isRouterIdentityError(error) ? 'HB_ROUTER_IDENTITY_REJECTED' : 'HB_ROUTER_OPERATION_FAILED');
    const logLevel = options.level === 'warn' ? 'warn' : 'error';
    const diagnostic = {
        errorId, requestId, operation, errorCode, status,
        message: error.message,
        databaseCode: error.code,
        detail: error.detail,
        hint: error.hint,
        table: error.table,
        column: error.column,
        constraint: error.constraint,
        diagnosticDetails: error.diagnosticDetails,
        hostErrorId: error.errorId || null,
        hostRequestId: error.requestId || null,
        hostDiagnostic: error.diagnostic || null,
        stack: error.stack
    };
    try {
        // Keep the logger receiver: its class methods use `this.formatMessage`.
        logger[logLevel](operation, diagnostic);
    } catch (loggingError) {
        // A logging outage must not prevent the router from receiving the
        // structured error response (and leave RouterOS waiting until timeout).
        console.error('[zero-touch] Failed to record router error', {
            errorId, requestId, operation, loggingError: loggingError.message
        });
    }
    if (status === 401 && options.routerProtocol !== true) {
        // RouterOS Fetch rejects a 401 without an authentication challenge.
        // Use an explicit enrollment challenge (the credential is POST-body
        // scoped, so do not advertise Basic or Bearer auth here).
        res.set('WWW-Authenticate', `HotBandoEnrollment realm="router-enrollment", error="${errorCode}", error_id="${errorId}"`);
    }
    res.set('Cache-Control', 'no-store, private')
        .set('X-HotBando-Error-ID', errorId)
        .set('X-HotBando-Error-Code', errorCode);
    if (requestId) res.set('X-Request-ID', requestId);
    if (options.routerProtocol === true) {
        res.set('X-HotBando-Outcome', 'error');
        const hostErrorId = error.errorId || 'unavailable';
        const hostRequestId = error.requestId || 'unavailable';
        return res.status(200).type('text/plain').send(
            `# HOTBANDO-ERROR-V1\nerror_id=${errorId}\nerror_code=${errorCode}\nrequest_id=${requestId || 'unavailable'}\nhost_error_id=${hostErrorId}\nhost_request_id=${hostRequestId}\nmessage=${options.safeMessage || 'Preparation could not be verified'}\n`
        );
    }
    return res.status(status).json({
        success: false,
        message: options.safeMessage || (isRouterIdentityError(error) ? error.message : 'Router operation could not be completed'),
        error_id: errorId,
        error_code: errorCode,
        request_id: requestId
    });
}

const enrollRateLimit = rateLimit({ windowMs: 15 * 60 * 1000, max: 60 });
const routerApiRateLimit = rateLimit({ windowMs: 60 * 1000, max: 60 });

function authRouterScope(scope, { routerProtocol = false, allowPending = false } = {}) {
    return async (req, res, next) => {
        if (!req.secure) {
            if (routerProtocol) return sendRouterError(req, res, 'Router authentication rejected', new Error('HTTPS is required'), {
                routerProtocol: true, status: 426, errorCode: 'HB_ROUTER_HTTPS_REQUIRED', safeMessage: 'HTTPS is required'
            });
            return res.status(426).json({ success: false, message: 'HTTPS is required' });
        }
        if (req.query?.credential || req.query?.secret) {
            if (routerProtocol) return sendRouterError(req, res, 'Router authentication rejected', new Error('Credentials are accepted only in POST bodies'), {
                routerProtocol: true, status: 400, errorCode: 'HB_ROUTER_CREDENTIAL_LOCATION_REJECTED', safeMessage: 'Credentials must be sent in the POST body'
            });
            return res.status(400).json({ success: false, message: 'Credentials are accepted only in POST bodies' });
        }
        const routerID = req.body?.router_id || req.params.routerID;
        const token = req.body?.credential;
        if (!routerID || !token) {
            if (routerProtocol) return sendRouterError(req, res, 'Router authentication rejected', new Error('Router authentication failed'), {
                routerProtocol: true, status: 401, level: 'warn', errorCode: 'HB_ROUTER_AUTH_REJECTED', safeMessage: 'Router authentication failed'
            });
            return res.status(401).json({ success: false, message: 'Router authentication failed' });
        }
        try {
            const credential = await findRouterCredential(routerID, scope, String(token));
            if (!credential || (credential.credentialKind === 'pending' && !allowPending)) {
                if (routerProtocol) return sendRouterError(req, res, 'Router authentication rejected', new Error('Router authentication failed'), {
                    routerProtocol: true, status: 401, level: 'warn', errorCode: 'HB_ROUTER_AUTH_REJECTED', safeMessage: 'Router authentication failed'
                });
                return res.status(401).json({ success: false, message: 'Router authentication failed' });
            }
            req.routerAuth = credential;
            req.routerID = routerID;
            next();
        } catch (error) {
            logger.error('Router credential validation failed', { routerID, scope, message: error.message });
            if (routerProtocol) return sendRouterError(req, res, 'Router authentication check failed', error, {
                routerProtocol: true, status: 503, errorCode: 'HB_ROUTER_AUTH_UNAVAILABLE', safeMessage: 'Router authentication is temporarily unavailable'
            });
            res.status(503).json({ success: false, message: 'Router authentication temporarily unavailable' });
        }
    };
}

function extractRouterPayload(req) {
    const b = req.body || {};
    return {
        serial: b.serial || b.serial_number,
        expectedSerial: b.expected_serial,
        provisioningSecret: b.secret,
        identity: b.identity,
        model: b.model,
        firmware: b.firmware,
        publicIp: b.public_ip || b.publicIp,
        routerId: b.router_id || b.device_id,
        sessionId: b.session_id,
        locationId: b.location_id || null,
        ssid: b.ssid || null
    };
}

// Step 1 reports observed hardware facts. This endpoint makes no router record
// and returns only a fixed ASCII status marker over certificate-verified TLS.
router.post('/prepare', enrollRateLimit, async (req, res) => {
    if (!req.secure) return res.status(426).json({ success: false, message: 'HTTPS is required' });
    if (req.query?.preparation_token || req.query?.secret) {
        return res.status(400).json({ success: false, message: 'Credentials are accepted only in POST bodies' });
    }
    try {
        const result = await enrollmentSessions.verifyPreparation({
            sessionId: req.body?.session_id,
            preparationToken: req.body?.preparation_token,
            serialNumber: req.body?.serial,
            identity: req.body?.identity,
            model: req.body?.model,
            firmwareVersion: req.body?.firmware,
            routerOsVersion: req.body?.routeros_version || req.body?.firmware
        });
        logger.info('Router preparation request verified', {
            requestId: req.requestId || null, sessionId: result.sessionId, routerSerial: result.serialNumber
        });
        return res.set('Cache-Control', 'no-store, private')
            .type('text/plain').send('# HOTBANDO-PREPARATION-VERIFIED-V1\n');
    } catch (error) {
        return sendRouterError(req, res, 'Router preparation verification failed', error, {
            level: 'warn', status: error.code === 'HB_ROUTEROS_VERSION_UNSUPPORTED' ? 422 : 401,
            errorCode: error.code || (error instanceof TypeError ? 'HB_ROUTER_PREPARATION_INPUT_INVALID' : 'HB_ROUTER_PREPARATION_REJECTED'),
            routerProtocol: true,
            safeMessage: error.message === 'RouterOS 7.19 or newer is required for certificate-verified enrollment'
                ? error.message : 'Preparation could not be verified for this enrollment session'
        });
    }
});

// ── POST /register — atomically consume the owner's one-time session ──
async function handleRegister(req, res) {
    try {
        if (!req.secure) return res.status(426).json({ success: false, message: 'HTTPS is required' });
        if (req.query?.secret || req.query?.credential) {
            return res.status(400).json({ success: false, message: 'Credentials are accepted only in POST bodies' });
        }
        const payload = extractRouterPayload(req);
        if (!payload.expectedSerial || !payload.serial ||
            normalizeSerial(payload.expectedSerial) !== normalizeSerial(payload.serial)) {
            return sendRouterError(req, res, 'Router enrollment serial validation failed',
                new Error('Provisioning serial is missing or does not match the owner-approved router'), {
                    status: 401,
                    level: 'warn',
                    errorCode: 'HB_ROUTER_ENROLLMENT_SERIAL_MISMATCH',
                    safeMessage: 'Provisioning credential is invalid or does not match this router'
                });
        }
        logger.info('Router enrollment registration request received', {
            requestId: req.requestId || null, sessionId: payload.sessionId || null,
            routerSerial: normalizeSerial(payload.serial) || null
        });
        const result = await registerRouter(payload);

        // Registration persists the serial-bound router as pending and returns
        // the poller. The subsequent authenticated package request performs
        // host peer confirmation and config creation together exactly once.
        const setupStatus = result.router.setup_status || 'pending';

        res.set('Cache-Control', 'no-store, private');
        res.set('Pragma', 'no-cache');
        res.set('Content-Type', 'text/plain; charset=utf-8');
        res.set('X-HotBando-Router-ID', result.router.router_id);
        res.set('X-HotBando-Status', setupStatus);
        res.set('Cache-Control', 'no-store, private');
        logger.info('Router enrollment committed; automatic provisioning response generated', {
            requestId: req.requestId || null, sessionId: payload.sessionId || null,
            routerID: result.router.router_id, setupStatus
        });
        res.send(`# HOTBANDO-REGISTRATION-VERIFIED-V1\n${result.script}`);
    } catch (error) {
        if (/one-time owner-issued|invalid, expired, revoked, or already used/i.test(error.message)) {
            return sendRouterError(req, res, 'Router enrollment credential rejected', error, {
                status: 401,
                level: 'warn',
                errorCode: 'HB_ROUTER_ENROLLMENT_CREDENTIAL_INVALID',
                safeMessage: 'Provisioning credential is invalid, expired, revoked, or already used'
            });
        }
        return sendRouterError(req, res, 'Zero-touch router registration failed', error, {
            safeMessage: 'Router enrollment could not be completed'
        });
    }
}
router.post('/register', enrollRateLimit, handleRegister);
router.get('/register', (_req, res) => res.status(405).set('Allow', 'POST').json({ success: false, message: 'POST with an owner-issued one-time credential is required' }));

// NOTE: there is intentionally NO public /bootstrap endpoint here. The
// bootstrap script embeds the registration secret, so it is served ONLY to
// authenticated admins via GET /api/admin/mikrotik-setup/bootstrap
// (routes/mikrotikSetup.js, protected by adminAuth). The former public route
// leaked the secret to anyone who could reach the server.

// Poll status is a small read-only response. A pending poll is followed by one
// authenticated package request, which confirms the host peer and generates
// the configuration in the same request.
async function serveProvisioningStatus(req, res) {
    try {
        // Only the currently installed poller may discover a staged rotation.
        // Its ordinary PROVISION-READY marker is intentionally backward
        // compatible with the existing poller protocol and causes one package
        // fetch; the staged token itself is never returned to the dashboard.
        const staged = req.routerAuth?.credentialKind === 'current'
            ? await getPendingRotationSet(req.routerID) : null;
        if (staged) {
            await db.execute('UPDATE mikrotiks SET last_poll_at = NOW() WHERE router_id = ?', [req.routerID]);
            return res.set('Cache-Control', 'no-store, private')
                .set('Content-Type', 'text/plain; charset=utf-8')
                .set('X-HotBando-Status', 'credential_refresh')
                .set('X-HotBando-Outcome', 'provision')
                .set('X-Request-ID', req.requestId || '')
                .send('# HOTBANDO-PROVISION-READY-V1\n');
        }
        const [rows] = await db.execute('SELECT setup_status FROM mikrotiks WHERE router_id = ?', [req.routerID]);
        let setupStatus = rows[0]?.setup_status;
        if (!setupStatus) return sendRouterError(req, res, 'Router provisioning status lookup failed', new Error('Router not found'), {
            routerProtocol: true, status: 404, errorCode: 'HB_ROUTER_NOT_FOUND', safeMessage: 'Router was not found'
        });
        await db.execute('UPDATE mikrotiks SET last_poll_at = NOW() WHERE router_id = ?', [req.routerID]);
        const state = setupStatus === 'pending' ? 'PENDING'
            : setupStatus === 'configuring' ? 'PROVISION'
                : setupStatus === 'configured' ? 'CONFIGURED' : 'ERROR';
        if (state === 'ERROR') return sendRouterError(req, res, 'Router provisioning status is invalid', new Error(`Unsupported router setup state: ${setupStatus}`), {
            routerProtocol: true, status: 409, errorCode: 'HB_ROUTER_STATE_INVALID', safeMessage: 'Router state is not ready for provisioning'
        });
        const marker = state === 'PENDING'
            ? '# HOTBANDO-PENDING-V1\n'
            : state === 'PROVISION'
                ? '# HOTBANDO-PROVISION-READY-V1\n'
                : '# HOTBANDO-CONFIGURED-V1\n';
        res.set('Cache-Control', 'no-store, private').set('Content-Type', 'text/plain; charset=utf-8')
            .set('X-HotBando-Status', setupStatus)
            .set('X-HotBando-Outcome', state.toLowerCase())
            .set('X-Request-ID', req.requestId || '')
            .send(marker);
    } catch (error) {
        return sendRouterError(req, res, 'Router provisioning status check failed', error, {
            routerProtocol: true,
            safeMessage: 'Router provisioning status could not be checked'
        });
    }
}
router.post('/provision/status', routerApiRateLimit, authRouterScope('poll', { routerProtocol: true }), serveProvisioningStatus);

router.post('/poller-refresh/verify', routerApiRateLimit, authRouterScope('poll', { routerProtocol: true, allowPending: true }), async (req, res) => {
    try {
        if (req.routerAuth?.credentialKind !== 'pending' || !await verifyPendingRotation(req.routerID, hashToken(String(req.body.credential)))) {
            return sendRouterError(req, res, 'Staged poller verification rejected', new Error('Staged poll credential is not valid for this router'), {
                routerProtocol: true, status: 401, errorCode: 'HB_POLLER_REFRESH_VERIFY_REJECTED', safeMessage: 'Staged poller verification was rejected'
            });
        }
        logger.info('Router poller refresh staged credential verified', {
            requestId: req.requestId || null, routerID: req.routerID,
            credentialKind: req.routerAuth?.credentialKind || 'unknown', outcome: 'verified'
        });
        return res.set('Cache-Control', 'no-store, private').type('text/plain')
            .set('X-HotBando-Outcome', 'verified').send('# HOTBANDO-REFRESH-VERIFIED-V1\n');
    } catch (error) {
        return sendRouterError(req, res, 'Staged poller verification failed', error, {
            routerProtocol: true, safeMessage: 'Staged poller verification could not be completed'
        });
    }
});

router.post('/poller-refresh/activate', routerApiRateLimit, authRouterScope('poll', { routerProtocol: true, allowPending: true }), async (req, res) => {
    try {
        const activation = await activatePendingRotation(req.routerID, hashToken(String(req.body.credential)));
        if (!activation?.success) return sendRouterError(req, res, 'Staged poller activation rejected', new Error('Poller rotation has not been verified or has expired'), {
            routerProtocol: true, status: 409, errorCode: 'HB_POLLER_REFRESH_ACTIVATE_REJECTED', safeMessage: 'Poller activation requires a verified staged credential'
        });
        logger.info('Router poller refresh activation accepted', {
            requestId: req.requestId || null, routerID: req.routerID,
            credentialKind: req.routerAuth?.credentialKind || 'unknown',
            outcome: activation.idempotent ? 'idempotent_retry' : 'credentials_promoted',
            generation: req.routerAuth?.generation ?? null
        });
        return res.set('Cache-Control', 'no-store, private').type('text/plain')
            .set('X-HotBando-Outcome', 'activated').send('# HOTBANDO-REFRESH-ACTIVATED-V1\n');
    } catch (error) {
        return sendRouterError(req, res, 'Staged poller activation failed', error, {
            routerProtocol: true, safeMessage: 'Staged poller activation could not be completed'
        });
    }
});

// ── POST /provision — per-router poll credential, body only ──
async function serveScript(req, res) {
    try {
        const routerID = req.routerID;
        const staged = req.routerAuth?.credentialKind === 'current'
            ? await getPendingRotationSet(routerID) : null;
        if (staged) {
            const [routers] = await db.execute(
                'SELECT router_id, router_name, wireguard_ip FROM mikrotiks WHERE router_id = ?', [routerID]
            );
            const target = routers[0];
            if (!target) throw new Error('Router record not found during poller refresh delivery');
            const script = generatePollerRefreshScript({
                routerID: target.router_id,
                routerName: target.router_name || target.router_id,
                assignedIp: target.wireguard_ip || '',
                credentials: staged
            });
            const pkg = createProvisioningPackage(script);
            res.set('Cache-Control', 'no-store, private').set('Pragma', 'no-cache')
                .set('Content-Type', 'text/plain; charset=utf-8')
                .set('X-HotBando-Router-ID', routerID)
                .set('X-HotBando-Status', 'credential_refresh')
                .set('X-HotBando-Outcome', 'provision')
                .set('X-HotBando-Source-Commit', pkg.sourceCommit)
                .set('X-HotBando-Package-ID', pkg.packageId)
                .set('X-HotBando-Payload-SHA256', pkg.payloadSha256)
                .set('X-Request-ID', req.requestId || '');
            logger.info('Authenticated poller refresh package delivered', {
                requestId: req.requestId || null, routerID, packageId: pkg.packageId,
                sourceCommit: pkg.sourceCommit, payloadSha256: pkg.payloadSha256, payloadBytes: pkg.payloadBytes
            });
            return res.send(pkg.body);
        }
        const result = await provisionRouter({
            routerId: routerID,
            requestId: req.requestId || null
        });

        // This timestamp means an authenticated polling request was accepted
        // and processed. It is deliberately separate from heartbeat and from
        // proof that the downloaded RouterOS script was executed.
        await db.execute('UPDATE mikrotiks SET last_poll_at = NOW() WHERE router_id = ?', [routerID]);

        res.set('Cache-Control', 'no-store, private');
        res.set('Pragma', 'no-cache');
        res.set('Content-Type', 'text/plain; charset=utf-8');
        res.set('X-HotBando-Router-ID', routerID);
        res.set('X-HotBando-Status', result.status || (result.pending ? 'pending' : 'configuring'));
        res.set('X-Request-ID', req.requestId || '');
        if (result.status === 'configured') {
            res.set('X-HotBando-Outcome', 'configured');
            res.send('# HOTBANDO-CONFIGURED-V1\n');
            return;
        }
        if (result.pending) {
            res.set('X-HotBando-Outcome', 'pending');
            res.send('# HOTBANDO-PENDING-V1\n');
            return;
        }
        if (!result.pending) {
            const pkg = createProvisioningPackage(result.script);
            res.set('X-HotBando-Source-Commit', pkg.sourceCommit);
            res.set('X-HotBando-Package-ID', pkg.packageId);
            res.set('X-HotBando-Payload-SHA256', pkg.payloadSha256);
            res.set('X-HotBando-Outcome', 'provision');
            logger.info('Provisioning script delivered to router', {
                requestId: req.requestId || null,
                routerID,
                sourceCommit: pkg.sourceCommit,
                packageId: pkg.packageId,
                payloadSha256: pkg.payloadSha256,
                payloadBytes: pkg.payloadBytes
            });
            res.send(pkg.body);
            return;
        }
        res.send('# HOTBANDO-PENDING-V1\n');
    } catch (error) {
        return sendRouterError(req, res, 'Router configuration delivery failed', error, {
            routerProtocol: true,
            errorCode: error.code || 'HB_ROUTER_CONFIGURATION_DELIVERY_FAILED',
            safeMessage: 'Router configuration could not be delivered'
        });
    }
}
router.post('/provision', routerApiRateLimit, authRouterScope('poll', { routerProtocol: true }), serveScript);
router.get('/provision/:routerID', (_req, res) => res.status(405).set('Allow', 'POST').json({ success: false, message: 'POST with a router-scoped credential is required' }));

// ── POST /repair-script — one-time repair script download ──
// The short-lived bearer token is in the HTTPS POST body, never the URL.
router.post('/repair-script', routerApiRateLimit, (req, res) => {
    if (!req.secure) return res.status(426).json({ success: false, message: 'HTTPS is required' });
    if (req.query?.token || req.query?.secret) return res.status(400).json({ success: false, message: 'Credentials are accepted only in POST bodies' });
    const token = String(req.body?.token || '');
    const safeId = findRepairToken(token);
    if (!safeId) return res.status(404).send('not found');
    let source = null;
    for (const suffix of ['applying', 'rsc']) {
        try { source = fs.readFileSync(repairFilePath(safeId, suffix), 'utf8'); break; } catch (e) { /* try next */ }
    }
    if (!source) return res.status(404).send('not found');
    repairLog(safeId, 'script downloaded by router');
    res.set('Content-Type', 'text/plain; charset=utf-8');
    res.set('Cache-Control', 'no-store');
    res.send(source);
});
router.get('/repair-script/:token', (_req, res) => res.status(405).set('Allow', 'POST').send('POST is required'));

// ── GET /repair-status/:routerID — delivery state of a pushed repair ──
// (state only; no script contents, no credentials)
router.get('/repair-status/:routerID', (req, res) => {
    res.json({ success: true, ...routerRepairState(req.params.routerID) });
});

// ── POST/GET /heartbeat — liveness check and verified setup completion ──
async function handleHeartbeat(req, res) {
    try {
        const body = req.body || {};
        const routerID = req.routerID;
        if (!routerID) return res.status(401).json({ success: false, message: 'Router authentication failed' });

        const [rows] = await db.execute(
            'SELECT setup_status, ssid, wireguard_ip, wireguard_public_key, updated_at, last_heartbeat_at FROM mikrotiks WHERE router_id = ?',
            [routerID]
        );
        const router = rows[0] || null;
        if (!router) return res.status(404).json({ success: false, message: 'Router not found' });

        let setupVerified = false;
        if (String(body.setup_complete || '') === '1' && router.setup_status === 'configuring' && router.wireguard_public_key) {
            const status = await wireguardService.getServerStatus();
            const handshake = Number(status?.peerHandshakes?.[router.wireguard_public_key]) || 0;
            const ageSeconds = Date.now() / 1000 - handshake;
            setupVerified = !!status?.running && handshake > 0 && ageSeconds >= 0 && ageSeconds <= 180;
            if (setupVerified) {
                const [promotionResult] = await db.execute(
                    `UPDATE mikrotiks SET status = 'online', setup_status = 'configured', setup_step = 3,
                        setup_completed_at = NOW(), wireguard_configured = 1, last_seen = NOW(), last_heartbeat_at = NOW()
                     WHERE router_id = ? AND setup_status = 'configuring'`,
                    [routerID]
                );
                setupVerified = Number(promotionResult?.affectedRows ?? promotionResult?.rowCount ?? 0) > 0;
                if (!setupVerified) {
                    logger.warn('Zero-touch completion state changed before verification was recorded', { routerID });
                }
            } else {
                logger.warn('Zero-touch completion reported without a fresh WireGuard handshake', { routerID });
            }
        }

        await db.execute(
            // A router heartbeat proves only that its management script can
            // reach the API. Online status is promoted only above, after the
            // host confirms a fresh WireGuard handshake.
            `UPDATE mikrotiks SET last_seen = NOW(), last_heartbeat_at = NOW()
             WHERE router_id = ?`,
            [routerID]
        );
        const [latestRows] = await db.execute(
            'SELECT setup_status, ssid, wireguard_ip, updated_at FROM mikrotiks WHERE router_id = ?', [routerID]
        );
        const latest = latestRows[0] || router;

        // Apply any pending remote repair (background, never blocks the reply)
        maybeApplyRouterRepair(routerID);

        res.json({
            success: true,
            ok: true,
            setupVerified,
            needsConfig: latest.setup_status !== 'configured',
            configVersion: latest.updated_at || null,
            ssid: latest.ssid || null
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
}
router.post('/heartbeat', routerApiRateLimit, authRouterScope('heartbeat'), handleHeartbeat);
router.get('/heartbeat', (_req, res) => res.status(405).set('Allow', 'POST').json({ success: false, message: 'POST with a router-scoped credential is required' }));

module.exports = router;
