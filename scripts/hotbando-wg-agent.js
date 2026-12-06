'use strict';

// Narrow HTTPS control plane for a dedicated WireGuard host. This process is
// intentionally limited to fixed operations; request data is never a command.
const crypto = require('crypto');
const fs = require('fs');
const https = require('https');
const path = require('path');
const { execFile } = require('child_process');
const { promisify } = require('util');
const execFileAsync = promisify(execFile);

const PORT = Number(process.env.WG_AGENT_PORT || 9443);
const BIND = process.env.WG_AGENT_BIND || '0.0.0.0';
const INTERFACE = process.env.WG_INTERFACE || 'wg0';
if (!/^[A-Za-z0-9_.-]{1,15}$/.test(INTERFACE)) throw new Error('WG_INTERFACE is invalid');
const PEERS_DIR = process.env.WG_PEERS_DIR || '/etc/wireguard/hotbando-peers';
const STATE_DIR = process.env.WG_AGENT_STATE_DIR || '/var/lib/hotbando-wg-agent';
const APPLY_BIN = process.env.WG_APPLY_BIN || '/usr/local/bin/hotbando-wg-apply';
const STATUS_FILE = process.env.WG_STATUS_FILE || '/etc/wireguard/.wg-status-result';
const NETWORK = process.env.WG_NETWORK || '10.7.0.0/16';
const HMAC_SECRET = String(process.env.WG_HOST_AGENT_HMAC_SECRET || '');
const CLOCK_SKEW_SECONDS = 60;
const BODY_LIMIT = 256 * 1024;
let mutationQueue = Promise.resolve();

function timingSafeEqualHex(left, right) {
    if (!/^[a-f0-9]{64}$/.test(left || '') || !/^[a-f0-9]{64}$/.test(right || '')) return false;
    return crypto.timingSafeEqual(Buffer.from(left, 'hex'), Buffer.from(right, 'hex'));
}

function sha256(body) { return crypto.createHash('sha256').update(body).digest('hex'); }

function isValidIpv4(value) {
    const parts = String(value || '').split('.');
    return parts.length === 4 && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

function ipToInt(value) { return String(value).split('.').reduce((n, part) => ((n << 8) | Number(part)) >>> 0, 0); }
function ipInNetwork(ip, cidr) {
    const [network, prefixText] = String(cidr).split('/');
    const prefix = Number(prefixText);
    if (!isValidIpv4(ip) || !isValidIpv4(network) || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return (ipToInt(ip) & mask) === (ipToInt(network) & mask);
}

function isValidKey(value) {
    if (typeof value !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(value)) return false;
    try { return Buffer.from(value, 'base64').length === 32 && Buffer.from(value, 'base64').toString('base64') === value; }
    catch (_) { return false; }
}

async function run(command, args) {
    const { stdout = '' } = await execFileAsync(command, args, { timeout: 8000, maxBuffer: 128 * 1024, windowsHide: true });
    return stdout.trim();
}

async function consumeNonce(nonce, now) {
    if (!/^[a-f0-9]{48}$/.test(nonce)) return false;
    fs.mkdirSync(path.join(STATE_DIR, 'nonces'), { recursive: true, mode: 0o700 });
    const file = path.join(STATE_DIR, 'nonces', nonce);
    try {
        const fd = fs.openSync(file, 'wx', 0o600);
        fs.writeSync(fd, String(now)); fs.closeSync(fd);
    } catch (error) {
        if (error.code === 'EEXIST') return false;
        throw error;
    }
    // Prune old replay markers opportunistically; retain a longer window than
    // the accepted timestamp skew to survive clock-boundary retries safely.
    try {
        for (const entry of fs.readdirSync(path.join(STATE_DIR, 'nonces'))) {
            const candidate = path.join(STATE_DIR, 'nonces', entry);
            const stat = fs.statSync(candidate);
            if (now - Math.floor(stat.mtimeMs / 1000) > 3600) fs.unlinkSync(candidate);
        }
    } catch (_) { /* replay protection remains active if pruning is unavailable */ }
    return true;
}

function readJson(req) {
    return new Promise((resolve, reject) => {
        const parts = []; let size = 0;
        req.on('data', chunk => {
            size += chunk.length;
            if (size > BODY_LIMIT) { reject(Object.assign(new Error('Request body too large'), { statusCode: 413 })); req.destroy(); }
            else parts.push(chunk);
        });
        req.on('end', () => {
            try { resolve(JSON.parse(Buffer.concat(parts).toString('utf8') || '{}')); }
            catch (_) { reject(Object.assign(new Error('Request body must be valid JSON'), { statusCode: 400 })); }
        });
        req.on('error', reject);
    });
}

function verifyDescriptor(descriptor) {
    if (!descriptor || typeof descriptor !== 'object' || Array.isArray(descriptor)) throw new Error('Peer descriptor must be an object');
    const { routerId, publicKey, ip } = descriptor;
    if (typeof routerId !== 'string' || !/^[A-Za-z0-9_.:-]{1,96}$/.test(routerId)) throw new Error('routerId is invalid');
    if (!isValidKey(publicKey)) throw new Error('publicKey must be a canonical WireGuard key');
    if (!ipInNetwork(ip, NETWORK)) throw new Error(`ip must be inside configured WireGuard network ${NETWORK}`);
    return { routerId, publicKey, ip };
}

function peerPath(ip) { return path.join(PEERS_DIR, `${ip}.peer`); }

async function findDescriptorByKey(publicKey) {
    if (!fs.existsSync(PEERS_DIR)) return null;
    for (const name of fs.readdirSync(PEERS_DIR).filter(item => item.endsWith('.peer'))) {
        const file = path.join(PEERS_DIR, name);
        const parts = fs.readFileSync(file, 'utf8').trimEnd().split('\t');
        if (parts[2] === publicKey) return { file, routerId: parts[0], ip: parts[1] };
    }
    return null;
}

async function applyDescriptors() {
    await run(APPLY_BIN, ['apply']);
    const raw = fs.readFileSync(STATUS_FILE, 'utf8');
    const status = JSON.parse(raw);
    if (status.running !== true || status.applyBlocked === true) throw new Error('Host watcher did not confirm the interface is ready');
    return status;
}

async function liveAllowedIps() {
    const output = await run('/usr/bin/wg', ['show', INTERFACE, 'allowed-ips']);
    return new Map(output.split('\n').filter(Boolean).map(line => {
        const [key, ...ips] = line.trim().split(/\s+/);
        return [key, ips];
    }));
}

function assertPeersApplied(peers, actual) {
    for (const peer of peers) {
        const ips = actual.get(peer.publicKey) || [];
        if (!ips.includes(`${peer.ip}/32`)) {
            throw new Error(`Live WireGuard state did not confirm router ${peer.routerId} at ${peer.ip}/32`);
        }
    }
}

async function writeAndApplyPeer({ peer, peersDir, apply, verify }) {
    const target = path.join(peersDir, `${peer.ip}.peer`);
    const previous = fs.existsSync(target) ? fs.readFileSync(target, 'utf8') : null;
    const temp = `${target}.${crypto.randomBytes(8).toString('hex')}.tmp`;
    fs.writeFileSync(temp, `${peer.routerId}\t${peer.ip}\t${peer.publicKey}\t\n`, { mode: 0o600, flag: 'wx' });
    fs.renameSync(temp, target);
    try {
        const status = await apply();
        await verify();
        return status;
    } catch (error) {
        if (previous === null) fs.unlinkSync(target);
        else {
            const restore = `${target}.${crypto.randomBytes(8).toString('hex')}.restore`;
            fs.writeFileSync(restore, previous, { mode: 0o600, flag: 'wx' });
            fs.renameSync(restore, target);
        }
        try { await apply(); }
        catch (rollbackError) { error.message += `; host peer rollback apply also failed: ${rollbackError.message}`; }
        throw error;
    }
}

async function perform(operation, payload) {
    switch (operation) {
    case 'health': {
        const running = (await run('/usr/bin/ip', ['link', 'show', INTERFACE]).then(() => true).catch(() => false));
        return { service: 'hotbando-wireguard-host-agent', interface: INTERFACE, interfaceRunning: running };
    }
    case 'server-identity': {
        const [publicKey, listenPort] = await Promise.all([
            run('/usr/bin/wg', ['show', INTERFACE, 'public-key']),
            run('/usr/bin/wg', ['show', INTERFACE, 'listen-port'])
        ]);
        if (!isValidKey(publicKey)) throw new Error('Host returned an invalid WireGuard server public key');
        return { publicKey, listenPort: Number(listenPort), interface: INTERFACE };
    }
    case 'interface-status': {
        const running = await run('/usr/bin/ip', ['link', 'show', INTERFACE]).then(() => true).catch(() => false);
        if (!running) return { running: false, interface: INTERFACE, peers: [], activePeers: 0 };
        const [listenPort, peersRaw, handshakesRaw, allowedRaw] = await Promise.all([
            run('/usr/bin/wg', ['show', INTERFACE, 'listen-port']), run('/usr/bin/wg', ['show', INTERFACE, 'peers']),
            run('/usr/bin/wg', ['show', INTERFACE, 'latest-handshakes']), run('/usr/bin/wg', ['show', INTERFACE, 'allowed-ips'])
        ]);
        const peerKeys = peersRaw.split(/\s+/).filter(Boolean);
        const handshakes = Object.fromEntries(handshakesRaw.split('\n').filter(Boolean).map(line => line.split(/\s+/)));
        const allowed = Object.fromEntries(allowedRaw.split('\n').filter(Boolean).map(line => {
            const [key, ...ips] = line.trim().split(/\s+/); return [key, ips.join(' ')];
        }));
        const now = Math.floor(Date.now() / 1000);
        return { running: true, interface: INTERFACE, listenPort: Number(listenPort), wgPeers: peerKeys.length,
            activePeers: peerKeys.filter(key => Number(handshakes[key] || 0) > 0 && now - Number(handshakes[key]) < 180).length,
            peerHandshakes: handshakes, peerAllowedIps: allowed, updatedAt: now };
    }
    case 'sync-peers': {
        if (!Array.isArray(payload.peers) || payload.peers.length > 5000) throw new Error('peers must be an array with at most 5000 entries');
        const validated = payload.peers.map(verifyDescriptor);
        const keys = new Set(); const ips = new Set();
        for (const peer of validated) {
            if (keys.has(peer.publicKey) || ips.has(peer.ip)) throw new Error('Peer list contains duplicate public keys or IP addresses');
            keys.add(peer.publicKey); ips.add(peer.ip);
        }
        fs.mkdirSync(PEERS_DIR, { recursive: true, mode: 0o700 });
        const existing = fs.readdirSync(PEERS_DIR).filter(name => name.endsWith('.peer'));
        const current = existing.map(name => {
            const parts = fs.readFileSync(path.join(PEERS_DIR, name), 'utf8').trimEnd().split('\t');
            return { name, routerId: parts[0], ip: parts[1], publicKey: parts[2] };
        });
        for (const peer of validated) {
            for (const old of current) {
                if ((old.ip === peer.ip || old.publicKey === peer.publicKey || old.routerId === peer.routerId) &&
                    (old.ip !== peer.ip || old.publicKey !== peer.publicKey || old.routerId !== peer.routerId)) {
                    throw new Error('Database peer list conflicts with an existing host-owned peer; refusing automatic replacement');
                }
            }
        }
        for (const peer of validated) {
            const body = `${peer.routerId}\t${peer.ip}\t${peer.publicKey}\t\n`;
            const target = peerPath(peer.ip); const tmp = `${target}.${crypto.randomBytes(8).toString('hex')}.tmp`;
            fs.writeFileSync(tmp, body, { mode: 0o600, flag: 'wx' }); fs.renameSync(tmp, target);
        }
        const status = await applyDescriptors();
        assertPeersApplied(validated, await liveAllowedIps());
        return { synchronized: validated.length, status };
    }
    case 'apply-peer': {
        const peer = verifyDescriptor(payload);
        fs.mkdirSync(PEERS_DIR, { recursive: true, mode: 0o700 });
        const byIp = path.join(PEERS_DIR, `${peer.ip}.peer`);
        for (const name of fs.readdirSync(PEERS_DIR).filter(item => item.endsWith('.peer'))) {
            const file = path.join(PEERS_DIR, name);
            const existing = fs.readFileSync(file, 'utf8').trimEnd().split('\t');
            const conflicts = existing[0] === peer.routerId || existing[1] === peer.ip || existing[2] === peer.publicKey;
            if (conflicts && (existing[0] !== peer.routerId || existing[1] !== peer.ip || existing[2] !== peer.publicKey)) {
                throw new Error('Peer identity conflicts with an existing host-owned descriptor; explicit reconciliation is required');
            }
        }
        const status = await writeAndApplyPeer({
            peer, peersDir: PEERS_DIR,
            apply: applyDescriptors,
            verify: async () => assertPeersApplied([peer], await liveAllowedIps())
        });
        return { peer: { routerId: peer.routerId, publicKey: peer.publicKey, ip: peer.ip }, status };
    }
    case 'remove-peer': {
        if (!isValidKey(payload.publicKey)) throw new Error('publicKey must be a canonical WireGuard key');
        const owned = await findDescriptorByKey(payload.publicKey);
        if (!owned) return { removed: false, reason: 'no-hotbando-owned-peer-descriptor' };
        const config = fs.readFileSync('/etc/wireguard/wg0.conf', 'utf8');
        const outsideManaged = config.replace(/# BEGIN HOTBANDO MANAGED PEERS[\s\S]*?# END HOTBANDO MANAGED PEERS\n?/g, '');
        const escapedKey = payload.publicKey.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        if (new RegExp(`^\\s*PublicKey\\s*=\\s*${escapedKey}\\s*$`, 'm').test(outsideManaged)) {
            throw new Error('Peer key also appears outside the HotBando managed config block; refusing removal');
        }
        const saved = fs.readFileSync(owned.file, 'utf8');
        fs.unlinkSync(owned.file);
        try {
            await run(APPLY_BIN, ['--remove-owned-peer', payload.publicKey]);
            const liveKeys = (await run('/usr/bin/wg', ['show', INTERFACE, 'peers'])).split(/\s+/).filter(Boolean);
            if (liveKeys.includes(payload.publicKey)) throw new Error('Host still reports the removed peer on the live interface');
            const raw = fs.readFileSync(STATUS_FILE, 'utf8');
            const status = JSON.parse(raw);
            if (status.running !== true || status.applyBlocked === true) throw new Error('Host watcher did not confirm a safe peer removal');
            return { removed: true, routerId: owned.routerId, status };
        } catch (error) {
            const temp = `${owned.file}.${crypto.randomBytes(8).toString('hex')}.restore`;
            fs.writeFileSync(temp, saved, { mode: 0o600, flag: 'wx' }); fs.renameSync(temp, owned.file);
            try { await run(APPLY_BIN, ['apply']); }
            catch (rollbackError) {
                throw new Error(`${error.message}; failed to restore host peer state: ${rollbackError.message}`);
            }
            throw error;
        }
    }
    case 'peer-status': {
        if (!isValidKey(payload.publicKey)) throw new Error('publicKey must be a canonical WireGuard key');
        const status = await perform('interface-status', {});
        const ip = status.peerAllowedIps?.[payload.publicKey] || null;
        return { present: ip !== null, allowedIps: ip, handshakeEpoch: Number(status.peerHandshakes?.[payload.publicKey] || 0), status };
    }
    case 'handshakes': {
        const status = await perform('interface-status', {});
        return { updatedAt: status.updatedAt, handshakes: status.peerHandshakes || {}, activePeers: status.activePeers || 0 };
    }
    default: throw Object.assign(new Error('Unsupported host-agent operation'), { statusCode: 404, code: 'WG_AGENT_OPERATION_UNKNOWN' });
    }
}

function createHandler() {
    return async (req, res) => {
        const send = (status, value) => { res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' }); res.end(JSON.stringify(value)); };
        try {
            if (req.method !== 'POST' || !/^\/v1\/[a-z-]+$/.test(req.url || '')) return send(404, { success: false, code: 'NOT_FOUND', message: 'Not found' });
            const secret = HMAC_SECRET;
            if (Buffer.byteLength(secret) < 32) return send(503, { success: false, code: 'AGENT_MISCONFIGURED', message: 'Host agent authentication is not configured' });
            const bodyBuffer = await new Promise((resolve, reject) => {
                const chunks = []; let size = 0;
                let oversized = false;
                req.on('data', chunk => {
                    size += chunk.length;
                    if (size > BODY_LIMIT) { oversized = true; chunks.length = 0; }
                    else if (!oversized) chunks.push(chunk);
                });
                req.on('end', () => oversized
                    ? reject(Object.assign(new Error('Request body too large'), { statusCode: 413 }))
                    : resolve(Buffer.concat(chunks)));
                req.on('error', reject);
            });
            const ts = String(req.headers['x-hotbando-timestamp'] || '');
            const nonce = String(req.headers['x-hotbando-nonce'] || '');
            const supplied = String(req.headers['x-hotbando-signature'] || '');
            const epoch = Number(ts);
            if (!/^\d{10}$/.test(ts) || !Number.isInteger(epoch) || Math.abs(Math.floor(Date.now() / 1000) - epoch) > CLOCK_SKEW_SECONDS) return send(401, { success: false, code: 'AUTH_TIMESTAMP_INVALID', message: 'Request timestamp is outside the allowed window' });
            if (!/^[a-f0-9]{48}$/.test(nonce)) return send(401, { success: false, code: 'AUTH_NONCE_INVALID', message: 'Request nonce is invalid' });
            const expected = crypto.createHmac('sha256', secret).update(`${ts}\n${nonce}\n${req.method}\n${req.url}\n${sha256(bodyBuffer)}`).digest('hex');
            if (!timingSafeEqualHex(expected, supplied)) return send(401, { success: false, code: 'AUTH_SIGNATURE_INVALID', message: 'Request signature is invalid' });
            if (!await consumeNonce(nonce, epoch)) return send(409, { success: false, code: 'AUTH_REPLAY_DETECTED', message: 'Request nonce has already been used' });
            let payload;
            try { payload = JSON.parse(bodyBuffer.toString('utf8') || '{}'); }
            catch (_) { return send(400, { success: false, code: 'INVALID_JSON', message: 'Request body must be valid JSON' }); }
            const operation = req.url.slice('/v1/'.length);
            const mutate = ['sync-peers', 'apply-peer', 'remove-peer'].includes(operation);
            const task = () => perform(operation, payload);
            const result = mutate
                ? await (mutationQueue = mutationQueue.then(task, task))
                : await task();
            return send(200, { success: true, operation, result });
        } catch (error) {
            const status = error.statusCode || 503;
            const errorId = `HB-WG-${crypto.randomUUID()}`;
            const code = error.code || 'WG_HOST_OPERATION_FAILED';
            process.stderr.write(`${new Date().toISOString()} ${errorId} ${req.method} ${req.url} ${code}: ${error.message}\n`);
            return send(status, { success: false, error_id: errorId, code, message: error.message });
        }
    };
}

function start() {
    if (Buffer.byteLength(HMAC_SECRET) < 32) throw new Error('Set WG_HOST_AGENT_HMAC_SECRET to at least 32 random bytes');
    const certFile = process.env.WG_AGENT_TLS_CERT || '/etc/letsencrypt/live/wg-host.example/fullchain.pem';
    const keyFile = process.env.WG_AGENT_TLS_KEY || '/etc/letsencrypt/live/wg-host.example/privkey.pem';
    const server = https.createServer({ cert: fs.readFileSync(certFile), key: fs.readFileSync(keyFile), minVersion: 'TLSv1.2' }, createHandler());
    server.requestTimeout = 10000; server.headersTimeout = 5000; server.maxHeadersCount = 30;
    server.listen(PORT, BIND, () => process.stdout.write(`WireGuard host agent listening on ${BIND}:${PORT}\n`));
    return server;
}

if (require.main === module) start();
module.exports = { createHandler, perform, verifyDescriptor, writeAndApplyPeer, isValidKey, isValidIpv4, ipInNetwork, timingSafeEqualHex, start };
