/**
 * MikroTik Setup Routes — Self-contained, real-time SSE terminal
 *
 * GET  /api/mikrotik-setup/detect         — verify a MikroTik at given IP
 * GET  /api/mikrotik-setup/scan           — scan local ARP table for MikroTik OUI
 * POST /api/mikrotik-setup/configure      — SSE stream: detect → register → WireGuard
 * GET  /api/mikrotik-setup/server-status  — WireGuard server status
 * POST /api/mikrotik-setup/apply-server   — re-apply WireGuard server config
 */

const express = require('express');
const router = express.Router();
const { adminAuth } = require('../middleware/authMiddleware');
const mikrotikDetector = require('../utils/mikrotikDetector');
const routerManager = require('../utils/routerManager');
const wireguardService = require('../utils/wireguard');
const quickSetupWireguard = require('../utils/quickSetupWireguard');
const db = require('../config/database');
const logger = require('../utils/logger');

function isPrivateLanIp(ip) {
    if (!ip) return false;
    if (String(ip).startsWith('10.7.')) return false;
    if (String(ip).startsWith('10.')) return true;
    if (String(ip).startsWith('192.168.')) return true;
    if (String(ip).startsWith('127.')) return true;
    if (String(ip).startsWith('172.')) {
        const second = parseInt(String(ip).split('.')[1], 10);
        return second >= 16 && second <= 31;
    }
    return false;
}

router.use(adminAuth);

// ── SSE helper ──
function createSSE(res) {
    res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive',
        'X-Accel-Buffering': 'no'
    });

    let closed = false;
    const send = (event, data) => {
        if (closed) return;
        try {
            res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
        } catch (e) { closed = true; }
    };
    const close = () => { closed = true; try { res.end(); } catch (e) {} };
    res.on('close', () => { closed = true; });

    return { send, close, isClosed: () => closed };
}

// ── GET /detect — Verify a MikroTik at IP ──
router.get('/detect', async (req, res) => {
    try {
        const { ip, port = 8728, user = 'admin', password = '' } = req.query;
        if (!ip) return res.status(400).json({ success: false, message: 'IP is required' });

        const result = await mikrotikDetector.verifyMikrotik(ip, parseInt(port), user, password);

        // Auto-discover factory/default credentials when the supplied ones fail
        // AUTH on a real RouterOS box (so a fresh router can be onboarded
        // without typing a password). Non-routers stay fast (single attempt).
        if (result.authFailed) {
            const found = await mikrotikDetector.findWorkingCredentials(ip, parseInt(port));
            if (found) {
                Object.assign(result, found);
                result.credentialsAuto = { user: found.user, password: found.password };
            }
        }

        if (result.isMikrotik && !result.authFailed) {
            // Check if already in DB
            const [existing] = await db.execute(
                'SELECT id, router_id, router_name, setup_status FROM mikrotiks WHERE host = ?', [ip]
            );
            result.inDatabase = existing.length > 0;
            result.existingRouter = existing[0] || null;
        }

        // Actionable truth instead of a dead-end "not a MikroTik"
        if (!result.isMikrotik) {
            const inTunnel = ip.startsWith('10.7.');
            if (inTunnel) {
                try {
                    const [rows] = await db.execute(
                        'SELECT router_id, router_name, setup_status FROM mikrotiks WHERE wireguard_ip = ? LIMIT 1', [ip]
                    );
                    if (rows.length > 0) {
                        const r = rows[0];
                        result.message = `Router "${r.router_name || r.router_id}" is registered (${r.setup_status}) but its tunnel is DOWN — it has never connected (no WireGuard handshake). Power it on, check its internet, or re-run its bootstrap script. Nothing is wrong with Detect.`;
                        result.tunnelDown = true;
                        result.existingRouter = { router_id: r.router_id, router_name: r.router_name };
                    } else {
                        result.message = `No registered router owns tunnel IP ${ip}. A router appears here only after it phones home (bootstrap import) and you press Connect.`;
                    }
                } catch (e) {
                    result.message = `Tunnel IP ${ip} is unreachable — the router has not connected yet.`;
                    result.tunnelDown = true;
                }
            } else if (result.authFailed) {
                result.message = `A MikroTik responded at ${ip} but the credentials were rejected and no default credentials worked. Enter the correct admin password (Manual connect).`;
            } else if (isPrivateLanIp(ip)) {
                result.message = `This HotBando server cannot reach ${ip}:${parseInt(port)} — that address lives on the technician laptop/router LAN, not on the cloud. Auto-Detect and Detect-by-IP will never see a factory router at 192.168.88.1. Open Site Setup, copy the site script, paste it in WebFig Terminal at http://192.168.88.1 (WAN must have internet), then wait for PENDING and press Connect.`;
                result.useSiteSetup = true;
            } else {
                result.message = `Nothing responding at ${ip}:${parseInt(port)}. Check power, cable/WiFi, and that the router API (port ${parseInt(port)}) is reachable from this server. For a plugged-in factory router, use Site Setup (zero-touch script) instead of Detect-by-IP.`;
                result.useSiteSetup = true;
            }
        }

        res.json({ success: true, ...result });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// ── GET /scan — Scan ARP table for MikroTik OUIs + WireGuard tunnel network ──
// On a cloud server the container ARP only sees docker — so this also probes
// every router's assigned WireGuard IP (10.7.0.0/16). A remote router that
// phoned home appears here exactly as if it were on the local LAN
// (source: 'tunnel'). Dar team never needs Detect-by-IP.
router.get('/scan', async (req, res) => {
    try {
        const devices = await mikrotikDetector.scanForMikroTik(req.query.network || null);
        // Merge tunnel devices (remote routers reachable over WireGuard).
        // Uses the same helper as /api/auto-detect/scan so both endpoints agree.
        try {
            const knownIps = new Set(devices.map(d => d.ip));
            for (const device of await mikrotikDetector.getTunnelDevices()) {
                if (!knownIps.has(device.ip)) devices.push(device);
            }
        } catch (e) { logger.warn('tunnel scan skipped: ' + e.message); }
        res.json({
            success: true,
            count: devices.length,
            devices: devices.map(d => ({
                ip: d.ip, mac: d.mac || null, source: d.source,
                isMikrotik: d.isMikrotik, needsCredentials: !!d.needsCredentials,
                credentialsFound: !!d.credentialsFound, identity: d.identity,
                model: d.model, firmware: d.firmware,
                inDatabase: d.inDatabase, existingRouter: d.existingRouter
            }))
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// ── POST /configure — SSE: verify, register, provision, and verify WireGuard ──
router.post('/configure', async (req, res) => {
    const sse = createSSE(res);
    const log = (msg, type = 'info') => sse.send('log', { message: msg, type, time: new Date().toISOString() });
    const {
        ip, port = 8728, user = 'admin', password = '', routerName, locationId,
        ssid = 'HotBando-Free-WiFi', latitude, longitude
    } = req.body;

    if (!ip) {
        sse.send('error', { success: false, message: 'IP address is required' });
        return sse.close();
    }

    (async () => {
        let conn;
        let routerID;
        let privateKeyForRedaction;
        try {
            log(`Connecting to MikroTik at ${ip}:${port}...`);
            sse.send('progress', { step: 1, total: 8, label: 'Detecting MikroTik' });
            const RouterOSAPI = require('node-routeros').RouterOSAPI;
            conn = new RouterOSAPI({ host: ip, user, password, port: parseInt(port, 10), timeout: 8000 });
            let connectTimeout;
            try {
                await Promise.race([
                    conn.connect(),
                    new Promise((_, reject) => { connectTimeout = setTimeout(() => reject(new Error('Connection timeout (8s)')), 9000); })
                ]);
            } finally {
                clearTimeout(connectTimeout);
            }

            const [identity] = await conn.write('/system/identity/print');
            const [resource] = await conn.write('/system/resource/print');
            const [board] = await conn.write('/system/routerboard/print');
            const routerIdentity = identity?.name || 'Unknown';
            const routerModel = board?.['board-name'] || resource?.['board-name'] || 'Unknown';
            const routerFirmware = resource?.version || 'Unknown';
            const routerSerial = board?.serial_number || '';
            if (!routerSerial) throw Object.assign(new Error('Stable hardware serial is required for safe router registration'), { step: 'identity' });

            // This read-only readiness check must pass before registration or any RouterOS mutation.
            const wanPreflight = await routerManager.inspectWanRoute(conn);
            if (!wanPreflight.activeDefaultRoute) {
                throw Object.assign(new Error(wanPreflight.defaultRouteExists
                    ? 'Default route exists but is inactive; restore WAN before setup'
                    : 'No default route exists; configure WAN before setup'), { step: 'wan-preflight', checks: wanPreflight });
            }

            const finalName = routerName || routerIdentity || `Router-${String(ip).replace(/\./g, '-')}`;
            const registration = await routerManager.registerVerifiedRouter({
                serialNumber: routerSerial, routerName: finalName, host: ip,
                port: parseInt(port, 10), user, password, ssid, model: routerModel, firmware: routerFirmware
            });
            if (!registration?.success || !registration.data?.routerID) {
                throw Object.assign(new Error(registration?.message || 'Verified router registration failed'), {
                    step: 'register', code: registration?.code
                });
            }
            routerID = registration.data.routerID;
            sse.send('detected', { identity: routerIdentity, model: routerModel, firmware: routerFirmware, serial: routerSerial });

            sse.send('progress', { step: 4, total: 8, label: 'Preparing WireGuard identity' });
            const [serverKeys, savedIdentity] = await Promise.all([
                Promise.resolve(wireguardService.ensureServerKeys()),
                quickSetupWireguard.loadOrCreateRouterKeys({ db, routerId: routerID, wireguardService })
            ]);
            privateKeyForRedaction = savedIdentity.routerKeys.privateKey;
            if (!serverKeys?.publicKey) throw new Error('WireGuard server public key is not configured');
            sse.send('keys-generated', { assignedIp: savedIdentity.assignedIp });

            let finalLatitude = latitude;
            let finalLongitude = longitude;
            let finalLocationName = finalName;
            if ((!finalLatitude || !finalLongitude) && locationId) {
                const [locations] = await db.execute('SELECT name, latitude, longitude FROM locations WHERE id=? LIMIT 1', [locationId]);
                if (locations.length) {
                    finalLatitude = finalLatitude || locations[0].latitude;
                    finalLongitude = finalLongitude || locations[0].longitude;
                    finalLocationName = locations[0].name || finalName;
                }
            }

            log('Applying owned WireGuard resources on the router...');
            sse.send('progress', { step: 5, total: 8, label: 'Configuring WireGuard on router' });
            const result = await quickSetupWireguard.provisionQuickSetup({
                conn, db, wireguardService, routerId: routerID,
                routerKeys: savedIdentity.routerKeys, serverKeys,
                assignedIp: savedIdentity.assignedIp, presharedKey: savedIdentity.presharedKey,
                completion: {
                    latitude: finalLatitude, longitude: finalLongitude,
                    locationName: finalLocationName, locationId,
                    model: routerModel, firmware: routerFirmware, serial: routerSerial
                }
            });
            sse.send('progress', { step: 8, total: 8, label: 'Verified WireGuard tunnel and saved completion state' });
            log('Setup complete: a fresh server-observed WireGuard handshake was verified', 'success');
            sse.send('done', {
                success: true,
                router: {
                    routerID, routerName: finalName, ip, model: routerModel, firmware: routerFirmware,
                    wireguard: { assignedIp: savedIdentity.assignedIp, publicKey: savedIdentity.routerKeys.publicKey }
                },
                tunnelVerified: true,
                handshake: result.serverStatus.peerHandshakes[savedIdentity.routerKeys.publicKey]
            });
        } catch (error) {
            const rawMessage = String(error?.message || 'Quick setup failed');
            const secrets = [password, privateKeyForRedaction].filter(Boolean);
            const safeMessage = secrets.reduce((message, secret) => message.split(secret).join('[redacted]'), rawMessage);
            logger.error('Quick setup failed:', safeMessage);
            if (routerID) {
                try { await quickSetupWireguard.markQuickSetupFailed(db, routerID); }
                catch (stateError) { logger.error('Could not record failed quick-setup state:', stateError.message); }
            }
            log(`Setup failed: ${safeMessage}`, 'error');
            sse.send('error', { success: false, message: safeMessage, step: error.step || 'provision', code: error.code, checks: error.checks });
        } finally {
            try { conn?.close(); } catch (closeError) { logger.warn('Router API close failed:', closeError.message); }
            sse.close();
        }
    })();
});

// ── GET /bootstrap — one-touch site script with server values baked in ──
// Admin copies it (or sends via WhatsApp); site person pastes once into
// WebFig Terminal. Everything after that is automatic.
router.get('/bootstrap', async (req, res) => {
    try {
        const routerProvision = require('../utils/routerProvision');
        res.json({
            success: true,
            script: routerProvision.generateBootstrapScript({
                allowCaRepair: req.query.selfRepair === 'true'
            }),
            mode: req.query.selfRepair === 'true' ? 'authorized-ca-repair' : 'read-only'
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// Latest router-side diagnostic per serial for the admin Site Setup dashboard.
router.get('/preflight-reports', async (req, res) => {
    try {
        const [reports] = await db.execute(
            `SELECT p.diagnostic_id, p.serial_number, p.router_identity, p.model,
                    p.routeros_version, p.status, p.failed_check, p.checks_summary, p.created_at
               FROM router_preflight_reports p
               JOIN (SELECT serial_number, MAX(id) AS latest_id
                       FROM router_preflight_reports GROUP BY serial_number) latest
                 ON latest.latest_id = p.id
              ORDER BY p.created_at DESC LIMIT 100`
        );
        res.json({ success: true, reports });
    } catch (error) {
        logger.error('Router preflight reports unavailable', { error: error.message });
        res.status(503).json({ success: false, code: 'PREFLIGHT_REPORTS_UNAVAILABLE', reports: [] });
    }
});

// ── GET /server-status ──
router.get('/server-status', async (req, res) => {    try {
        const status = await wireguardService.getServerStatus();
        const peers = await wireguardService.getWireGuardPeers();
        res.json({ success: true, server: status, peers: peers.peers || [] });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// ── POST /apply-server — Force re-apply WireGuard server config ──
router.post('/apply-server', async (req, res) => {
    try {
        const result = await wireguardService.applyServerConfig();
        res.json(result);
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

module.exports = router;
