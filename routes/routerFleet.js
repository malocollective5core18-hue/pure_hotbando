/**
 * Router Fleet — Cloud remote management via collector tunnels.
 *
 * Endpoints (admin only):
 *   GET    /api/router-fleet/collectors     list connected collectors
 *   GET    /api/router-fleet/routers        routers known to collectors + DB
 *   POST   /api/router-fleet/detect         trigger discovery on a collector
 *   POST   /api/router-fleet/mikrotik       proxy a MikroTik API command
 *   POST   /api/router-fleet/register       register a discovered router in DB
 */

const express = require('express');
const crypto = require('crypto');
const router = express.Router();
const db = require('../config/database');
const { adminAuth } = require('../middleware/authMiddleware');
const { setupCollectorTunnel, responseWaiters } = require('../utils/collectorTunnel');
const routerManager = require('../utils/routerManager');

let collectorTunnel = null;
function setTunnel(tunnel) { collectorTunnel = tunnel; }

router.use(adminAuth);

// List connected collectors (the "virtual computers" on customer LANs).
router.get('/collectors', async (req, res) => {
    if (!collectorTunnel) {
        return res.json({ success: true, collectors: [], note: 'tunnel not initialized' });
    }
    res.json({ success: true, collectors: collectorTunnel.getCollectors() });
});

// Routers discovered by collectors, merged with registered routers in DB.
router.get('/routers', async (req, res) => {
    try {
        const [registered] = await db.execute(
            `SELECT id, router_id, router_name, host, port, status, setup_status, ssid, model,
                    latitude, longitude, last_seen, created_at
             FROM mikrotiks ORDER BY created_at DESC`
        );

        // Augment with routers detected by collectors but not yet registered.
        const detected = [];
        if (collectorTunnel) {
            for (const c of collectorTunnel.getCollectors()) {
                const hb = collectorTunnel.getHeartbeatData(c.key);
                if (!hb || !Array.isArray(hb.routers)) continue;
                for (const r of hb.routers) {
                    if (!r.connected) continue;
                    const alreadyRegistered = registered.some((x) => x.host === r.host);
                    if (alreadyRegistered) continue;
                    detected.push({
                        router_id: null,
                        router_name: r.identity || `Router @ ${r.host}`,
                        host: r.host,
                        port: r.port || 8728,
                        status: 'detected',
                        setup_status: 'pending',
                        model: r.model,
                        firmware: r.firmware,
                        last_seen: r.lastSeen,
                        detected_by: c.key,
                        collector_router_key: r.key,
                        discovery_key: `${c.key}:${r.key}`
                    });
                }
            }
        }

        res.json({ success: true, routers: registered.concat(detected) });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// Trigger auto-detection on a specific collector (scans its LAN for MikroTik).
router.post('/detect', async (req, res) => {
    try {
        const { collectorKey } = req.body;
        if (!collectorKey) {
            return res.status(400).json({ success: false, message: 'collectorKey is required' });
        }
        if (!collectorTunnel || !collectorTunnel.isConnected(collectorKey)) {
            return res.status(409).json({ success: false, message: 'Collector not connected' });
        }

        // Ask collector to (re)discover local MikroTik routers. We do this by
        // having the collector attempt connections to candidate IPs; the result
        // is reported back via the next heartbeat. For immediate feedback we
        // also probe a few common MikroTik IPs through the tunnel.
        const probe = await proxyCommand(collectorKey, '/system/identity/print', {});
        if (!probe.ok) {
            // Collector may have no router yet; tell it to scan.
            collectorTunnel.sendToCollector(collectorKey, { type: 'scan' });
            return res.json({
                success: true,
                message: 'Detection triggered on collector. Results arrive via heartbeat.'
            });
        }

        res.json({
            success: true,
            message: 'Collector reachable.',
            identity: probe.data
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// Proxy an arbitrary MikroTik API command through a collector tunnel.
router.post('/mikrotik', async (req, res) => {
    try {
        const { collectorKey, path, args, router } = req.body;
        if (!collectorKey || !path) {
            return res.status(400).json({ success: false, message: 'collectorKey and path are required' });
        }
        const result = await proxyCommand(collectorKey, path, args || {}, router);
        res.json({ success: result.ok, data: result.data, error: result.error });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// Register a discovered router into the HotBando DB.
router.post('/register', async (req, res) => {
    try {
        const {
            routerName, host, port = 8728, user = 'admin', password,
            ssid, locationName, latitude, longitude, collectorKey, routerKey
        } = req.body;
        if (!routerName || !host || !collectorKey || !routerKey) {
            return res.status(400).json({ success: false, message: 'routerName, host, collectorKey and routerKey are required' });
        }
        if (!collectorTunnel || !collectorTunnel.isConnected(collectorKey)) {
            return res.status(409).json({ success: false, message: 'Collector is not connected; router identity could not be verified' });
        }
        const heartbeat = collectorTunnel.getHeartbeatData(collectorKey);
        const discovered = heartbeat?.routers?.find(item =>
            item.key === routerKey && item.host === host && Number(item.port || 8728) === Number(port)
        );
        if (!discovered || !discovered.connected) {
            return res.status(409).json({ success: false, message: 'Collector discovery does not match this router host and port' });
        }
        const boardResult = await proxyCommand(collectorKey, '/system/routerboard/print', {}, routerKey);
        const board = Array.isArray(boardResult.data) ? boardResult.data[0] : boardResult.data;
        const serialNumber = board && (board.serial_number || board['serial-number']);
        if (!boardResult.ok || !serialNumber) {
            return res.status(409).json({ success: false, message: 'RouterBOARD did not return a verifiable serial; no router was registered' });
        }

        const result = await routerManager.registerVerifiedRouter({
            serialNumber,
            routerName,
            host,
            port,
            user,
            // Collector-managed routers authenticate through their collector.
            // Store a unique non-default sentinel until direct API credentials
            // are supplied by an administrator.
            password: password || crypto.randomBytes(32).toString('hex'),
            ssid,
            model: board['board-name'] || null
        });
        if (!result.success) {
            return res.status(result.code === 'ROUTER_IDENTITY_CONFLICT' ? 409 : 400)
                .json({ success: false, message: result.message, code: result.code });
        }
        if (locationName || latitude || longitude) {
            await db.execute(
                'UPDATE mikrotiks SET location_name = COALESCE(?, location_name), latitude = COALESCE(?, latitude), longitude = COALESCE(?, longitude) WHERE router_id = ?',
                [locationName || null, latitude || null, longitude || null, result.data.routerID]
            );
        }
        return res.json({ success: true, message: 'Router registered using verified hardware identity.', router: result.data });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

async function proxyCommand(key, path, args, router) {
    return new Promise((resolve) => {
        if (!collectorTunnel || !collectorTunnel.isConnected(key)) {
            return resolve({ ok: false, data: null, error: 'collector not connected' });
        }
        const id = 'fleet_' + Date.now() + '_' + Math.random().toString(36).slice(2);
        const msg = { type: 'mikrotik', id, path, args, router };
        const timer = setTimeout(() => {
            responseWaiters.delete(id);
            resolve({ ok: false, data: null, error: 'collector timeout' });
        }, 20000);
        responseWaiters.set(id, { resolve, timer });
        collectorTunnel.sendToCollector(key, msg);
    });
}

module.exports = router;
module.exports.setTunnel = setTunnel;
