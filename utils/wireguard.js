/**
 * WireGuard Service — Render is the control plane; a dedicated Linux host
 * owns the live WireGuard interface, private key, and router peers.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const db = require('../config/database');
const logger = require('./logger');
const { encrypt, isEncrypted } = require('./encryption');
const hostAgent = require('./wireguardHostAgentClient');
const {
    allocateWireGuardIp,
    parseReservedList,
    markAllocated,
    releaseAllocation
} = require('./wireguardAllocation');

const WG_INTERFACE = process.env.WG_INTERFACE || 'wg0';
const WG_PORT = parseInt(process.env.WG_PORT) || 51820;
const WG_NETWORK = process.env.WG_NETWORK || '10.77.0.0/24';
const WG_SERVER_IP = process.env.WG_SERVER_IP || '10.77.0.1';
// Public uplink iface for NAT masquerade (GCP=ens4, DigitalOcean=eth0)
const WG_PUBLIC_IFACE = process.env.WG_PUBLIC_IFACE || 'ens4';

// Container paths: use shared volume for host-side WG management
// /host-wireguard maps to /etc/wireguard on the host
const WG_HOST_DIR = fs.existsSync('/host-wireguard') ? '/host-wireguard' : '/etc/wireguard';
const WG_KEYS_DIR = path.join(WG_HOST_DIR, 'hotbando-keys');
const SERVER_PUBLIC_KEY_FILE = path.join(WG_KEYS_DIR, 'server.key.pub');
const SERVER_PRIVATE_KEY_FILE = path.join(WG_KEYS_DIR, 'server.key');
const WG_CONF = path.join(WG_HOST_DIR, `${WG_INTERFACE}.conf`);
// The app never needs the server private key. It only needs the public key
// (to embed in router scripts) and a directory where it can drop public peer
// descriptors. The host watcher turns those descriptors into live wg0 peers.
const WG_SERVER_PUBLIC_KEY = (process.env.WG_SERVER_PUBLIC_KEY || '').trim();
const WG_PEERS_DIR = process.env.WG_PEERS_DIR || (
    fs.existsSync('/host-wireguard-peers')
        ? '/host-wireguard-peers'
        : path.join(WG_HOST_DIR, 'hotbando-peers')
);
const WG_STATUS_FILE = process.env.WG_STATUS_FILE || (
    fs.existsSync('/var/run/hotbando/wg-status-result')
        ? '/var/run/hotbando/wg-status-result'
        : path.join(WG_HOST_DIR, '.wg-status-result')
);
const REMOTE_AGENT_CONFIGURED = Boolean(String(process.env.WG_HOST_AGENT_URL || '').trim() || String(process.env.WG_HOST_AGENT_HMAC_SECRET || '').trim());

class WireGuardService {
    constructor() {
        // This must be a reachable UDP/WireGuard host. Do not use the Render
        // app domain here; customer-facing HTTPS URLs use PUBLIC_BASE_URL.
        this.serverPublicIp = process.env.SERVER_PUBLIC_HOST || process.env.SERVER_PUBLIC_IP || 'hotbandowifi.online';
        this.listenPort = WG_PORT;
        this.networkCidr = WG_NETWORK;
        this.serverIp = WG_SERVER_IP;
        this.interfaceName = WG_INTERFACE;
    }

    // ── Key generation (X25519 via Node.js crypto) ──

    generateKeyPair() {
        const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519', {
            publicKeyEncoding: { type: 'spki', format: 'der' },
            privateKeyEncoding: { type: 'pkcs8', format: 'der' }
        });
        return {
            privateKey: privateKey.slice(-32).toString('base64'),
            publicKey: publicKey.slice(-32).toString('base64')
        };
    }

    generatePresharedKey() {
        return crypto.randomBytes(32).toString('base64');
    }

    // ── Server key management (persisted on disk) ──

    ensureServerKeys() {
        // Preferred: the public key is injected from the host. Never generate a
        // new server keypair inside the app container — the host wg0 interface
        // already owns the private key, and a fresh keypair would silently
        // produce router scripts that can never handshake.
        if (WG_SERVER_PUBLIC_KEY) {
            return { publicKey: WG_SERVER_PUBLIC_KEY, privateKey: null };
        }

        try {
            if (fs.existsSync(SERVER_PUBLIC_KEY_FILE) && fs.existsSync(SERVER_PRIVATE_KEY_FILE)) {
                const pub = fs.readFileSync(SERVER_PUBLIC_KEY_FILE, 'utf8').trim();
                const priv = fs.readFileSync(SERVER_PRIVATE_KEY_FILE, 'utf8').trim();
                return { publicKey: pub, privateKey: priv };
            }

            if (fs.existsSync(SERVER_PUBLIC_KEY_FILE)) {
                return {
                    publicKey: fs.readFileSync(SERVER_PUBLIC_KEY_FILE, 'utf8').trim(),
                    privateKey: null
                };
            }

            throw new Error(
                'WG_SERVER_PUBLIC_KEY is not configured and no host server public key is mounted. ' +
                'Refusing to generate a new server keypair inside the app container.'
            );
        } catch (error) {
            if (/Refusing to generate/.test(error.message)) throw error;
            logger.error('Failed to read WireGuard server keys:', error.message);
            throw error;
        }
    }

    // ── Next available IP ──

    async getNextAvailableIp() {
        // Delegates to the safe allocator. It consults DB rows, published peer
        // descriptors and the host status file, honours WG_NETWORK / reserved
        // addresses, serializes concurrent requests, and NEVER returns a
        // hard-coded fallback address on failure.
        return allocateWireGuardIp({
            db,
            fs,
            peersDir: WG_PEERS_DIR,
            statusFile: WG_STATUS_FILE,
            network: WG_NETWORK,
            serverIp: WG_SERVER_IP,
            reservedIps: parseReservedList(process.env.WG_RESERVED_IPS, WG_NETWORK)
        });
    }

    // ── Peer descriptors (safe hand-off to the host watcher) ──
    //
    // The app container must not hold the server private key or write wg0.conf.
    // It only publishes one small descriptor per approved router into a shared
    // directory. The host-side watcher validates and applies them with `wg set`
    // and persists them into wg0.conf.

    ensurePeersDir() {
        try {
            fs.mkdirSync(WG_PEERS_DIR, { recursive: true, mode: 0o700 });
            return true;
        } catch (error) {
            logger.error('Cannot create WireGuard peers dir ' + WG_PEERS_DIR + ': ' + error.message);
            return false;
        }
    }

    peerFilePath(ip) {
        return path.join(WG_PEERS_DIR, `${String(ip).replace(/[^0-9.]/g, '')}.peer`);
    }

    writePeerFile({ routerId, publicKey, ip, presharedKey }) {
        if (!this.ensurePeersDir()) return false;
        if (!publicKey || !ip) return false;

        // Drop any previous descriptor for the same router on a different IP.
        try {
            for (const name of fs.readdirSync(WG_PEERS_DIR)) {
                if (!name.endsWith('.peer')) continue;
                const full = path.join(WG_PEERS_DIR, name);
                if (full === this.peerFilePath(ip)) continue;
                const [existingRouter] = fs.readFileSync(full, 'utf8').split('\t');
                if (existingRouter === String(routerId)) fs.unlinkSync(full);
            }
        } catch (e) { /* best effort */ }

        // Tab-separated: routerId, ip, publicKey, presharedKey
        const body = [
            String(routerId || ''),
            String(ip),
            String(publicKey),
            String(presharedKey || '')
        ].join('\t') + '\n';
        fs.writeFileSync(this.peerFilePath(ip), body, { mode: 0o600 });
        return true;
    }

    // Publish every router the owner has approved (configuring/configured).
    //
    // setup_status is the approval source of truth. Do NOT filter on
    // wireguard_configured here: that flag is only a reporting column, and a
    // query that requires it (plus the reaper below) silently drops the peer
    // descriptor of an approved router whenever the flag is still 0 — which is
    // exactly how a connected router loses its tunnel peer after a resync.
    async syncPeerFilesFromDb() {
        let peers = [];
        try {
            const [rows] = await db.execute(`
                SELECT router_id, router_name, wireguard_ip, wireguard_public_key, wireguard_preshared_key
                FROM mikrotiks
                WHERE setup_status IN ('configuring', 'configured')
                  AND wireguard_ip IS NOT NULL AND wireguard_ip != ''
                  AND wireguard_public_key IS NOT NULL AND wireguard_public_key != ''
            `);
            peers = rows;
        } catch (e) {
            logger.warn('Could not read WireGuard peers from DB: ' + e.message);
            return false;
        }

        if (REMOTE_AGENT_CONFIGURED) {
            try {
                const identity = await hostAgent.request('server-identity', {});
                if (identity.result?.publicKey !== this.ensureServerKeys().publicKey) {
                    throw new Error('Configured WG_SERVER_PUBLIC_KEY does not match the live WireGuard host identity');
                }
                const response = await hostAgent.request('sync-peers', { peers: peers.map(peer => ({
                    routerId: String(peer.router_id), publicKey: peer.wireguard_public_key, ip: peer.wireguard_ip
                })) });
                return response.result?.status?.running === true && response.result.status.applyBlocked !== true;
            } catch (error) {
                logger.error('Remote WireGuard host peer sync failed:', error.message);
                return false;
            }
        }
        if (!this.ensurePeersDir()) return false;

        const approved = new Set(peers.map(p => String(p.router_id)));
        for (const peer of peers) {
            this.writePeerFile({
                routerId: peer.router_id,
                publicKey: peer.wireguard_public_key,
                ip: peer.wireguard_ip,
                // The generated RouterOS script does not configure a
                // preshared key, so the host peer must not require one.
                presharedKey: ''
            });
        }

        // Remove descriptors for routers that are no longer approved.
        try {
            for (const name of fs.readdirSync(WG_PEERS_DIR)) {
                if (!name.endsWith('.peer')) continue;
                const full = path.join(WG_PEERS_DIR, name);
                const [existingRouter] = fs.readFileSync(full, 'utf8').split('\t');
                if (!approved.has(existingRouter)) fs.unlinkSync(full);
            }
        } catch (e) { /* best effort */ }

        return true;
    }

    triggerApply() {
        try {
            if (!this.ensurePeersDir()) return false;
            fs.writeFileSync(path.join(WG_PEERS_DIR, '.apply'), Date.now().toString(), { mode: 0o644 });
            return true;
        } catch (error) {
            logger.warn('Could not signal WireGuard watcher: ' + error.message);
            return false;
        }
    }

    // Kept for backwards compatibility: returns a description, never writes
    // wg0.conf or exposes the server private key.
    async ensureServerConfig() {
        await this.syncPeerFilesFromDb();
        return `peer descriptors in ${WG_PEERS_DIR}`;
    }

    // ── Apply peer descriptors (host watcher does the privileged work) ──

    async applyServerConfig() {
        if (REMOTE_AGENT_CONFIGURED) {
            try {
                const synced = await this.syncPeerFilesFromDb();
                if (!synced) return { success: false, message: 'Remote WireGuard host did not confirm peer synchronization' };
                const status = await this.getServerStatus();
                return status.running && !status.applyBlocked
                    ? { success: true, message: 'Remote WireGuard host and approved peers are ready', status }
                    : { success: false, message: 'Remote WireGuard host is not ready', status };
            } catch (error) {
                return { success: false, message: error.message };
            }
        }
        const synced = await this.syncPeerFilesFromDb();
        if (!synced) return { success: false, message: 'Could not synchronize approved WireGuard peers' };
        if (!this.triggerApply()) return { success: false, message: 'Could not signal the host WireGuard watcher' };

        try {
            // Give the host watcher a moment to apply when it is trigger-driven.
            await new Promise(resolve => setTimeout(resolve, 2000));
            const status = await this.getServerStatus();
            if (!status?.running || status.applyBlocked) {
                return { success: false, message: status?.applyBlocked
                    ? 'Host WireGuard peer-preservation check blocked the apply'
                    : 'Host WireGuard status does not confirm a running server', status };
            }
            return {
                success: true,
                message: 'WireGuard server configured and running',
                status
            };
        } catch (error) {
            logger.error('Failed to apply WireGuard peers:', error.message);
            return { success: false, message: error.message };
        }
    }

    // ── Add a peer to the server (publishes descriptor + triggers watcher) ──

    async addPeerToServer(routerId, routerPublicKey, routerIp, { requestId = null } = {}) {
        try {
            const identity = this.ensureServerKeys();
            if (REMOTE_AGENT_CONFIGURED) {
                let remoteIdentity;
                try {
                    remoteIdentity = await hostAgent.request('server-identity', requestId ? { requestId } : {});
                } catch (error) {
                    error.operation = error.operation || 'server-identity';
                    error.stage = error.stage || 'read-live-server-identity';
                    throw error;
                }
                if (remoteIdentity.result?.publicKey !== identity.publicKey) {
                    const error = new Error('Configured WG_SERVER_PUBLIC_KEY does not match the live WireGuard host identity');
                    error.code = 'WG_SERVER_IDENTITY_MISMATCH';
                    error.operation = 'server-identity';
                    error.stage = 'compare-configured-and-live-public-key';
                    throw error;
                }
                let response;
                try {
                    response = await hostAgent.request('apply-peer', {
                        routerId: String(routerId), publicKey: routerPublicKey, ip: routerIp,
                        ...(requestId ? { requestId } : {})
                    });
                } catch (error) {
                    error.operation = error.operation || 'apply-peer';
                    error.stage = error.stage || 'host-peer-apply';
                    throw error;
                }
                const applied = response.result?.peer;
                if (!applied || applied.publicKey !== routerPublicKey || applied.ip !== routerIp) {
                    const error = new Error('Remote WireGuard host did not confirm the requested peer identity');
                    error.code = 'WG_PEER_APPLY_CONFIRMATION_FAILED';
                    error.operation = 'apply-peer';
                    error.stage = 'verify-host-peer-confirmation';
                    throw error;
                }
                return { success: true, applied: true, status: response.result.status };
            }
            const written = this.writePeerFile({
                routerId,
                publicKey: routerPublicKey,
                ip: routerIp,
                // Keep host and router sides consistent: the provisioned
                // RouterOS peer does not send a preshared key.
                presharedKey: ''
            });
            if (!written) throw new Error('Could not write WireGuard peer descriptor');
            if (!this.triggerApply()) throw new Error('Could not signal the host WireGuard watcher');
            // Descriptor creation is not proof of a live peer. Wait briefly for
            // the host watcher and verify its published allowed-IP snapshot.
            const deadline = Date.now() + 10000;
            while (Date.now() < deadline) {
                const status = await this.getServerStatus();
                if (status.running && !status.applyBlocked && Array.isArray(status.allowedIps) && status.allowedIps.includes(routerIp)) {
                    return { success: true, applied: true, status };
                }
                await new Promise(resolve => setTimeout(resolve, 500));
            }
            throw new Error('Host watcher did not confirm the WireGuard peer was applied');
        } catch (error) {
            return { success: false, message: error.message, code: error.code || 'WG_HOST_AGENT_FAILED',
                errorId: error.errorId || null, requestId: error.requestId || requestId,
                operation: error.operation || null, stage: error.stage || null, timestamp: error.timestamp || null,
                diagnostic: error.diagnostic || null };
        }
    }

    // ── Remove a peer (drops descriptor + triggers watcher) ──

    async removePeerFromServer(routerPublicKey) {
        try {
            if (!routerPublicKey) throw new Error('routerPublicKey is required');
            if (REMOTE_AGENT_CONFIGURED) {
                const identity = await hostAgent.request('server-identity', {});
                if (identity.result?.publicKey !== this.ensureServerKeys().publicKey) {
                    throw new Error('Configured WG_SERVER_PUBLIC_KEY does not match the live WireGuard host identity');
                }
                const response = await hostAgent.request('remove-peer', { publicKey: routerPublicKey });
                return { success: true, removed: response.result?.removed === true, status: response.result?.status };
            }
            if (!this.ensurePeersDir()) throw new Error('Peers directory is unavailable');
            let removed = false;
            for (const name of fs.readdirSync(WG_PEERS_DIR)) {
                if (!name.endsWith('.peer')) continue;
                const full = path.join(WG_PEERS_DIR, name);
                const parts = fs.readFileSync(full, 'utf8').split('\t');
                if (parts[2] === routerPublicKey) {
                    fs.unlinkSync(full);
                    removed = true;
                }
            }
            if (!this.triggerApply()) throw new Error('Could not signal the host WireGuard watcher');
            return { success: true, removed };
        } catch (error) {
            return { success: false, message: error.message };
        }
    }

    // ── Get WireGuard status (runs on host via shared volume + status file) ──

    async getServerStatus() {
        const base = {
            running: false,
            interface: this.interfaceName,
            listenPort: this.listenPort,
            serverIp: this.serverIp,
            serverPublicIp: this.serverPublicIp,
            network: this.networkCidr
        };
        if (REMOTE_AGENT_CONFIGURED) {
            try {
                const response = await hostAgent.request('interface-status', {});
                const status = response.result || {};
                const identity = await hostAgent.request('server-identity', {});
                if (identity.result?.publicKey !== this.ensureServerKeys().publicKey) {
                    return { ...base, ...status, running: false, hostAgentReachable: true, identityMatches: false, error: 'Configured server public key does not match the live host identity' };
                }
                return { ...base, ...status, hostAgentReachable: true, identityMatches: true, serverPublicKey: identity.result.publicKey,
                    serverPublicIp: this.serverPublicIp, network: this.networkCidr };
            } catch (error) {
                return { ...base, running: false, hostAgentReachable: false, error: error.message };
            }
        }
        // Host watcher status (written by /usr/local/bin/hotbando-wg-apply)
        const statusResult = WG_STATUS_FILE;

        try {
            if (fs.existsSync(statusResult)) {
                const data = JSON.parse(fs.readFileSync(statusResult, 'utf8'));
                // The host watcher reports what wg0 is really bound to. Surface
                // a divergence with WG_PORT instead of silently generating router
                // scripts whose endpoint-port can never handshake.
                const hostPort = Number(data.listenPort) || 0;
                if (hostPort && hostPort !== this.listenPort) {
                    logger.warn(
                        `WireGuard listen port mismatch: WG_PORT=${this.listenPort} ` +
                        `but host wg0 listens on ${hostPort}. Router scripts will use ` +
                        `${this.listenPort} — align WG_PORT with the host before provisioning.`
                    );
                }
                return { ...base, ...data };
            }
        } catch (e) { /* fall through */ }

        // A config file alone does not prove the interface is active.
        const peers = [];
        try {
            const [rows] = await db.execute(`
                SELECT router_id, router_name, wireguard_ip, wireguard_public_key, status, last_seen
                FROM mikrotiks WHERE wireguard_configured = 1 AND wireguard_ip IS NOT NULL
            `);
            rows.forEach(r => {
                peers.push({
                    routerId: r.router_id, name: r.router_name,
                    wgIp: r.wireguard_ip, publicKey: r.wireguard_public_key,
                    status: r.status, lastSeen: r.last_seen
                });
            });
        } catch (e) { /* columns may not exist */ }

        return {
            running: false,
            interface: this.interfaceName,
            listenPort: this.listenPort,
            serverIp: this.serverIp,
            serverPublicIp: this.serverPublicIp,
            network: this.networkCidr,
            peers
        };
    }

    // ── Generate MikroTik WireGuard config commands ──

    generateMikroTikConfig(options) {
        const { routerName, assignedIp, privateKey, publicKey, serverPublicKey, serverEndpoint } = options;

        return `
# WireGuard Configuration — ${routerName}
# Generated: ${new Date().toISOString()}

# 1. Create WireGuard interface
/interface wireguard add name=wg-hotbando listen-port=13231 private-key="${privateKey}"

# 2. Add server as peer
/interface wireguard peers add \\
    interface=wg-hotbando \\
    public-key="${serverPublicKey}" \\
    endpoint-address=${serverEndpoint} \\
    endpoint-port=${this.listenPort} \\
    allowed-address=${this.serverIp}/32 \\
    persistent-keepalive=25s

# 3. Assign IP
/ip address add address=${assignedIp}/32 interface=wg-hotbando

# 4. Route to server network
/ip route add dst-address=${this.serverIp}/32 gateway=wg-hotbando

# 5. Firewall: allow WG traffic
/ip firewall filter add chain=input protocol=udp dst-port=13231 action=accept comment="WireGuard Input"
/ip firewall filter add chain=forward in-interface=wg-hotbando action=accept comment="WireGuard Fwd In"
/ip firewall filter add chain=forward out-interface=wg-hotbando action=accept comment="WireGuard Fwd Out"

# 6. Restrict API access to WG network
/ip service set api address=${this.networkCidr}
`;
    }

    // ── Database persistence ──

    async saveRouterWireGuard(routerId, assignedIp, publicKey, privateKey, presharedKey) {
        try {
            const [result] = await db.execute(`
                UPDATE mikrotiks SET
                    wireguard_ip = ?,
                    wireguard_public_key = ?,
                    wireguard_private_key = ?,
                    wireguard_preshared_key = ?,
                    wireguard_configured = 0,
                    setup_status = 'configuring',
                    setup_completed_at = NULL,
                    updated_at = NOW()
                WHERE router_id = ?
            `, [assignedIp, publicKey, encrypt(privateKey), encrypt(presharedKey), routerId]);
            if (!result?.affectedRows) throw new Error('Router WireGuard identity row was not updated');
            markAllocated(assignedIp);
            return { success: true };
        } catch (e) {
            releaseAllocation(assignedIp);
            logger.error('Could not save Router WireGuard info: ' + e.message);
            throw e;
        }
    }

    async protectRouterKeyMaterial(routerId, privateKey, presharedKey = '') {
        if (!routerId || !privateKey) throw new Error('Router identity and private key are required for secure storage');
        const storedPrivate = isEncrypted(privateKey) ? privateKey : encrypt(privateKey);
        const storedPreshared = isEncrypted(presharedKey) ? presharedKey : encrypt(presharedKey || '');
        if (storedPrivate === privateKey && storedPreshared === (presharedKey || '')) return;
        const [result] = await db.execute(
            `UPDATE mikrotiks SET wireguard_private_key = ?, wireguard_preshared_key = ?
             WHERE router_id = ? AND wireguard_private_key = ? AND COALESCE(wireguard_preshared_key, '') = ?`,
            [storedPrivate, storedPreshared, routerId, privateKey, presharedKey || '']
        );
        const affected = Number(result?.affectedRows ?? result?.rowCount ?? 0);
        if (!affected) {
            const [rows] = await db.execute(
                'SELECT wireguard_private_key, wireguard_preshared_key FROM mikrotiks WHERE router_id = ?', [routerId]
            );
            if (!rows[0] || !isEncrypted(rows[0].wireguard_private_key) ||
                (rows[0].wireguard_preshared_key && !isEncrypted(rows[0].wireguard_preshared_key))) {
                throw new Error('Legacy WireGuard key material could not be migrated to encrypted storage');
            }
        }
    }

    async getWireGuardPeers() {
        try {
            const runtimeStatus = await this.getServerStatus();

            const [peers] = await db.execute(`
                SELECT router_id, router_name, wireguard_ip, wireguard_public_key, status, last_seen,
                       wireguard_configured, setup_status
                FROM mikrotiks
                WHERE wireguard_configured = 1 OR wireguard_ip IS NOT NULL
                ORDER BY wireguard_ip
            `);
            return {
                success: true,
                runtimeAvailable: runtimeStatus?.running === true && !!runtimeStatus?.peerHandshakes,
                peers: peers.map(p => {
                    const handshake = Number(runtimeStatus?.peerHandshakes?.[p.wireguard_public_key]) || 0;
                    const handshakeAgeSeconds = Date.now() / 1000 - handshake;
                    const handshakeIsFresh = handshake > 0 && handshakeAgeSeconds >= 0 && handshakeAgeSeconds <= 180;
                    const hasHandshakeData = !!runtimeStatus?.peerHandshakes;
                    const peerIsOnline = hasHandshakeData
                        ? runtimeStatus.running && handshakeIsFresh
                        : false;
                    return {
                        routerId: p.router_id,
                        name: p.router_name,
                        wgIp: p.wireguard_ip,
                        publicKey: p.wireguard_public_key,
                        status: peerIsOnline ? 'online' : 'offline',
                        handshakeObserved: hasHandshakeData,
                        lastHandshakeAt: handshake > 0 ? new Date(handshake * 1000).toISOString() : null,
                        lastSeen: handshake > 0
                            ? new Date(handshake * 1000).toISOString()
                            : p.last_seen
                    };
                })
            };
        } catch (error) {
            logger.error('Could not read WireGuard peer runtime status:', error.message);
            return { success: false, runtimeAvailable: false, peers: [], message: error.message };
        }
    }

    // ── Legacy helpers (kept for backward compat) ──

    generateServerConfig(peers = []) {
        let config = `# HotBando WireGuard Server\n[Interface]\nAddress = ${this.serverIp}/24\nListenPort = ${this.listenPort}\nPrivateKey = <SERVER_PRIVATE_KEY>\n`;
        peers.forEach(peer => {
            config += `\n[Peer]\nPublicKey = ${peer.publicKey}\nAllowedIPs = ${peer.allowedIp}/32\n`;
        });
        return config;
    }

    getVpsSetupGuide() {
        return `# Host-managed WireGuard deployment
# Render runs the HotBando web app; a separate Linux host runs the WireGuard interface.
# Install scripts/install-wg-watcher.sh and scripts/install-wg-host-agent.sh on that host.
# Configure WG_HOST_AGENT_URL, WG_HOST_AGENT_HMAC_SECRET, and the live WG_SERVER_PUBLIC_KEY in Render.
# Never copy the server private key into Render.
# Server public host: ${this.serverPublicIp}
# WireGuard UDP port: ${this.listenPort}
# Network: ${this.networkCidr}`;
    }
}

module.exports = new WireGuardService();
