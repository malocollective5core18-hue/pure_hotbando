'use strict';

// Narrow HTTPS control plane for a dedicated WireGuard host. This process is
// intentionally limited to fixed operations; request data is never a command.
const crypto = require('crypto');
const fs = require('fs');
const https = require('https');
const net = require('net');
const path = require('path');
const { execFile, spawn } = require('child_process');
const { promisify } = require('util');
const execFileAsync = promisify(execFile);

const PORT = Number(process.env.WG_AGENT_PORT || 9443);
const DEFAULT_NETWORK = '10.77.0.0/24';
const DEFAULT_RESERVED_IPS = '10.77.0.1,10.77.0.2';
const DEFAULT_BIND = '127.0.0.1';
const BIND = process.env.WG_AGENT_BIND === undefined ? DEFAULT_BIND : process.env.WG_AGENT_BIND;
const INTERFACE = process.env.WG_INTERFACE || 'wg0';
if (!/^[A-Za-z0-9_.-]{1,15}$/.test(INTERFACE)) throw new Error('WG_INTERFACE is invalid');
if (INTERFACE !== 'wg0') throw new Error('The installed HotBando watcher supports only wg0');
if (net.isIP(BIND) === 0) throw new Error('WG_AGENT_BIND must be an IP address');
const PEERS_DIR = process.env.WG_PEERS_DIR || '/etc/wireguard/hotbando-peers';
const STATE_DIR = process.env.WG_AGENT_STATE_DIR || '/var/lib/hotbando-wg-agent';
const APPLY_BIN = process.env.WG_APPLY_BIN || '/usr/local/bin/hotbando-wg-apply';
const STATUS_FILE = process.env.WG_STATUS_FILE || '/etc/wireguard/.wg-status-result';
const WG_CONFIG_FILE = process.env.WG_CONFIG_FILE || `/etc/wireguard/${INTERFACE}.conf`;
if (WG_CONFIG_FILE !== '/etc/wireguard/wg0.conf') throw new Error('WG_CONFIG_FILE must match the installed watcher path /etc/wireguard/wg0.conf');
const APPLY_LOCK_FILE = '/run/hotbando-wg-apply.lock';
const NETWORK_CIDR = process.env.WG_NETWORK === undefined ? DEFAULT_NETWORK : process.env.WG_NETWORK;
const NETWORK = parseCidr(NETWORK_CIDR);
const DEFAULT_CONFIGURED_RESERVATIONS = NETWORK.cidr === DEFAULT_NETWORK
    ? DEFAULT_RESERVED_IPS
    : `${intToIp(NETWORK.firstHost)},${intToIp(NETWORK.firstHost + 1)}`;
const RESERVED_CIDRS = parseReservedCidrs(
    process.env.WG_RESERVED_IPS === undefined ? DEFAULT_CONFIGURED_RESERVATIONS : process.env.WG_RESERVED_IPS
);
if (RESERVED_CIDRS.some(range => range.start < NETWORK.start || range.end > NETWORK.end)) {
    throw new Error('WG_RESERVED_IPS must remain inside WG_NETWORK');
}
const HOST_ADDRESS_RESERVATION = ipRange(`${intToIp(NETWORK.firstHost)}/32`);
if (!RESERVED_CIDRS.some(range => rangesOverlap(range, HOST_ADDRESS_RESERVATION))) RESERVED_CIDRS.push(HOST_ADDRESS_RESERVATION);
if (NETWORK.cidr === DEFAULT_NETWORK) {
    const routerReservation = ipRange('10.77.0.2/32');
    if (!RESERVED_CIDRS.some(range => rangesOverlap(range, routerReservation))) RESERVED_CIDRS.push(routerReservation);
}
const HMAC_SECRET = String(process.env.WG_HOST_AGENT_HMAC_SECRET || '');
const CLOCK_SKEW_SECONDS = 60;
const BODY_LIMIT = 256 * 1024;
let mutationQueue = Promise.resolve();
const routerStatusInFlight = new Map();

function timingSafeEqualHex(left, right) {
    if (!/^[a-f0-9]{64}$/.test(left || '') || !/^[a-f0-9]{64}$/.test(right || '')) return false;
    return crypto.timingSafeEqual(Buffer.from(left, 'hex'), Buffer.from(right, 'hex'));
}

function sha256(body) { return crypto.createHash('sha256').update(body).digest('hex'); }

function isValidIpv4(value) {
    if (typeof value !== 'string' || net.isIP(value) !== 4) return false;
    return value.split('.').every(part => String(Number(part)) === part);
}

function ipToInt(value) { return value.split('.').reduce((n, part) => (n * 256) + Number(part), 0); }
function intToIp(value) {
    return [24, 16, 8, 0].map(shift => Math.floor(value / (2 ** shift)) % 256).join('.');
}

function ipRange(cidr, { allowHostBits = false } = {}) {
    if (typeof cidr !== 'string') throw new Error('CIDR must be a string');
    const match = cidr.match(/^((?:\d{1,3}\.){3}\d{1,3})\/(\d{1,2})$/);
    if (!match || !isValidIpv4(match[1])) throw new Error('CIDR is malformed');
    const prefix = Number(match[2]);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) throw new Error('CIDR prefix is out of range');
    const size = 2 ** (32 - prefix);
    const address = ipToInt(match[1]);
    const start = Math.floor(address / size) * size;
    if (!allowHostBits && start !== address) throw new Error('CIDR must use its canonical network address');
    return { cidr: `${intToIp(start)}/${prefix}`, prefix, start, end: start + size - 1 };
}

function parseCidr(cidr) {
    const parsed = ipRange(cidr);
    if (parsed.prefix < 8 || parsed.prefix > 30) throw new Error('WireGuard network prefix must be between /8 and /30');
    return { ...parsed, firstHost: parsed.start + 1, lastHost: parsed.end - 1 };
}

function parseReservedCidrs(value) {
    if (typeof value !== 'string') throw new Error('WG_RESERVED_IPS must be a comma separated list');
    if (!value.trim()) return [];
    return value.split(/[\s,]+/).filter(Boolean).map(item => ipRange(item.includes('/') ? item : `${item}/32`));
}

function ipInNetwork(ip, cidr = NETWORK) {
    if (!isValidIpv4(ip)) return false;
    const network = typeof cidr === 'string' ? parseCidr(cidr) : cidr;
    const number = ipToInt(ip);
    return number >= network.firstHost && number <= network.lastHost;
}

function rangesOverlap(left, right) { return left.start <= right.end && right.start <= left.end; }

function isValidKey(value) {
    if (typeof value !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(value)) return false;
    try { return Buffer.from(value, 'base64').length === 32 && Buffer.from(value, 'base64').toString('base64') === value; }
    catch (_) { return false; }
}

// Attach only filesystem metadata to failures. The request payload and the
// underlying error message are deliberately excluded from diagnostic logs.
function withFilesystemOperation(operation, filePath, action, destination = null) {
    try { return action(); }
    catch (error) {
        if (error && typeof error === 'object') {
            error.filesystemOperation = operation;
            if (error.path === undefined && filePath !== undefined) error.path = filePath;
            if (error.dest === undefined && destination !== null) error.dest = destination;
        }
        throw error;
    }
}

function safeDiagnosticValue(value) {
    if (value === undefined || value === null) return null;
    let result = String(value).replace(/[\r\n\t]+/g, ' ').slice(0, 300);
    const secrets = [HMAC_SECRET, process.env.WG_AGENT_TLS_KEY, process.env.WG_PRIVATE_KEY,
        process.env.WG_PRESHARED_KEY, process.env.WG_SERVER_PRIVATE_KEY, process.env.ENCRYPTION_KEY]
        .filter(secret => typeof secret === 'string' && secret.length >= 16);
    for (const secret of secrets) result = result.split(secret).join('[REDACTED]');
    return result;
}

function filesystemDiagnostic(error) {
    return {
        operation: safeDiagnosticValue(error?.filesystemOperation),
        syscall: safeDiagnosticValue(error?.syscall),
        code: safeDiagnosticValue(error?.filesystemCode ?? error?.code),
        path: safeDiagnosticValue(error?.path),
        destination: safeDiagnosticValue(error?.dest)
    };
}

function genericFilesystemFailure(error, message) {
    const wrapped = new Error(message, { cause: error });
    wrapped.filesystemOperation = error?.filesystemOperation;
    wrapped.filesystemCode = error?.code;
    wrapped.syscall = error?.syscall;
    wrapped.path = error?.path;
    wrapped.dest = error?.dest;
    return wrapped;
}

function logFilesystemFailure(error, context = {}) {
    const report = {
        timestamp: new Date().toISOString(),
        operation: context.operation || null,
        filesystem: filesystemDiagnostic(error)
    };
    process.stderr.write(`${JSON.stringify(report)}\n`);
}

async function run(command, args) {
    const { stdout = '' } = await execFileAsync(command, args, { timeout: 8000, maxBuffer: 128 * 1024, windowsHide: true });
    return stdout.trim();
}

async function withHostApplyLock(task) {
    const child = await new Promise((resolve, reject) => {
        const child = spawn('/usr/bin/flock', ['-x', APPLY_LOCK_FILE, '/usr/bin/node', '-e', 'process.stdout.write("LOCKED\\n");process.stdin.resume()'],
            { stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true });
        let output = '';
        let settled = false;
        const timer = setTimeout(() => {
            if (!settled) { settled = true; child.kill('SIGTERM'); reject(new Error('Timed out waiting for the WireGuard apply lock')); }
        }, 10000);
        child.once('error', error => { if (!settled) { settled = true; clearTimeout(timer); reject(error); } });
        child.stdout.on('data', chunk => {
            output += chunk.toString();
            if (!settled && output.includes('LOCKED\n')) { settled = true; clearTimeout(timer); resolve(child); }
        });
        child.once('exit', code => {
            if (!settled) { settled = true; clearTimeout(timer); reject(new Error(`Could not acquire the WireGuard apply lock (exit ${code})`)); }
        });
    });
    try { return await task(); }
    finally {
        child.stdin.end();
        await new Promise(resolve => child.once('exit', resolve));
    }
}

async function consumeNonce(nonce, now) {
    if (!/^[a-f0-9]{48}$/.test(nonce)) return false;
    withFilesystemOperation('create-agent-state-directory', STATE_DIR, () => fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 }));
    if (withFilesystemOperation('inspect-agent-state-directory', STATE_DIR, () => fs.lstatSync(STATE_DIR)).isSymbolicLink()) throw new Error('Agent state directory must not be a symbolic link');
    withFilesystemOperation('secure-agent-state-directory-permissions', STATE_DIR, () => fs.chmodSync(STATE_DIR, 0o700));
    const nonceDir = path.join(STATE_DIR, 'nonces');
    withFilesystemOperation('create-agent-nonce-directory', nonceDir, () => fs.mkdirSync(nonceDir, { recursive: true, mode: 0o700 }));
    if (withFilesystemOperation('inspect-agent-nonce-directory', nonceDir, () => fs.lstatSync(nonceDir)).isSymbolicLink()) throw new Error('Agent nonce directory must not be a symbolic link');
    withFilesystemOperation('secure-agent-nonce-directory-permissions', nonceDir, () => fs.chmodSync(nonceDir, 0o700));
    const file = path.join(nonceDir, nonce);
    try {
        const fd = withFilesystemOperation('create-replay-nonce-file', file, () => fs.openSync(file, 'wx', 0o600));
        withFilesystemOperation('write-replay-nonce-file', file, () => fs.writeSync(fd, String(now)));
        withFilesystemOperation('close-replay-nonce-file', file, () => fs.closeSync(fd));
    } catch (error) {
        if (error.code === 'EEXIST') return false;
        throw error;
    }
    // Prune old replay markers opportunistically; retain a longer window than
    // the accepted timestamp skew to survive clock-boundary retries safely.
    try {
        for (const entry of withFilesystemOperation('list-replay-nonce-files', nonceDir, () => fs.readdirSync(nonceDir))) {
            const candidate = path.join(nonceDir, entry);
            const stat = withFilesystemOperation('inspect-replay-nonce-file', candidate, () => fs.statSync(candidate));
            if (now - Math.floor(stat.mtimeMs / 1000) > 3600) withFilesystemOperation('remove-expired-replay-nonce-file', candidate, () => fs.unlinkSync(candidate));
        }
    } catch (error) {
        // Pruning is best-effort, but retain the underlying operation details
        // for the request's final diagnostic if another operation fails.
        logFilesystemFailure(error, { operation: 'prune-replay-nonces-best-effort' });
    }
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

function verifyDescriptor(descriptor, { network = NETWORK, reservedCidrs = RESERVED_CIDRS, checkReserved = true } = {}) {
    if (!descriptor || typeof descriptor !== 'object' || Array.isArray(descriptor)) throw new Error('Peer descriptor must be an object');
    const { routerId, publicKey, ip } = descriptor;
    if (typeof routerId !== 'string' || !/^[A-Za-z0-9_.:-]{1,96}$/.test(routerId)) throw new Error('routerId is invalid');
    if (!isValidKey(publicKey)) throw new Error('publicKey must be a canonical WireGuard key');
    if (!ipInNetwork(ip, network)) throw new Error(`ip must be a usable address inside configured WireGuard network ${network.cidr}`);
    if (checkReserved && reservedCidrs.some(range => rangesOverlap(ipRange(`${ip}/32`), range))) throw new Error('ip is reserved by WireGuard host configuration');
    return { routerId, publicKey, ip };
}

function parseAllowedIpOutput(output, source) {
    const records = [];
    for (const line of String(output || '').split(/\r?\n/).filter(Boolean)) {
        const [publicKey, ...rawAllowed] = line.trim().split(/\s+/);
        if (!isValidKey(publicKey) || !rawAllowed.length) throw new Error(`${source} returned malformed peer allocation data`);
        const values = rawAllowed.join(' ').split(/[\s,]+/).filter(Boolean);
        if (!values.length) throw new Error(`${source} returned a peer without AllowedIPs`);
        for (const value of values) {
            let range;
            try { range = ipRange(value.includes('/') ? value : `${value}/32`, { allowHostBits: true }); }
            catch (_) { throw new Error(`${source} returned a malformed AllowedIP`); }
            records.push({ publicKey, range, source });
        }
    }
    return records;
}

function parseConfigPeerAllocations(configText) {
    const records = [];
    let current = null;
    const finish = () => {
        if (!current) return;
        if (!current.publicKey) throw new Error('WireGuard config contains a peer without a public key');
        if (!isValidKey(current.publicKey)) throw new Error('WireGuard config contains an invalid peer public key');
        const values = current.allowedIps.join(',').split(',').map(value => value.trim()).filter(Boolean);
        if (!values.length) throw new Error('WireGuard config contains a peer without AllowedIPs');
        for (const value of values) {
            let range;
            try { range = ipRange(value, { allowHostBits: true }); }
            catch (_) { throw new Error('WireGuard config contains a malformed AllowedIP'); }
            records.push({ publicKey: current.publicKey, range, source: 'config' });
        }
        current = null;
    };
    for (const line of String(configText || '').split(/\r?\n/)) {
        const trimmed = line.trim();
        if (/^\[Peer\]$/i.test(trimmed)) { finish(); current = { publicKey: '', allowedIps: [] }; continue; }
        if (/^\[/.test(trimmed)) { finish(); continue; }
        if (!current || !trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;
        const match = trimmed.match(/^(PublicKey|AllowedIPs)\s*=\s*(.*?)\s*$/i);
        if (!match) continue;
        if (match[1].toLowerCase() === 'publickey') {
            if (current.publicKey) throw new Error('WireGuard config contains a peer with duplicate public keys');
            current.publicKey = match[2];
        } else current.allowedIps.push(match[2]);
    }
    finish();
    return records;
}

function parseInterfaceAddressOutput(output) {
    const records = [];
    for (const line of String(output || '').split(/\r?\n/).filter(Boolean)) {
        const match = line.match(/\binet\s+((?:\d{1,3}\.){3}\d{1,3})\/(\d{1,2})\b/);
        if (!match || !isValidIpv4(match[1])) throw new Error('WireGuard interface returned malformed IPv4 address data');
        const ip = match[1];
        records.push({ publicKey: null, ip, range: ipRange(`${ip}/32`), source: 'interface' });
    }
    return records;
}

function readManagedDescriptors(peersDir = PEERS_DIR, network = NETWORK, reservedCidrs = RESERVED_CIDRS) {
    if (!withFilesystemOperation('check-peer-descriptor-directory', peersDir, () => fs.existsSync(peersDir))) return [];
    const descriptors = [];
    for (const name of withFilesystemOperation('list-peer-descriptor-directory', peersDir, () => fs.readdirSync(peersDir)).filter(item => item.endsWith('.peer'))) {
        let text;
        const descriptorPath = path.join(peersDir, name);
        try { text = withFilesystemOperation('read-peer-descriptor', descriptorPath, () => fs.readFileSync(descriptorPath, 'utf8')); }
        catch (error) { throw genericFilesystemFailure(error, 'Could not read existing managed WireGuard peer descriptor'); }
        const firstLine = text.split(/\r?\n/, 1)[0];
        const parts = firstLine.split('\t');
        if (parts.length < 3 || parts.length > 4) throw new Error('An existing managed WireGuard peer descriptor is malformed');
        const [routerId, ip, publicKey] = parts;
        const peer = verifyDescriptor({ routerId, ip, publicKey }, { network, reservedCidrs, checkReserved: false });
        if (name !== `${peer.ip}.peer`) throw new Error('An existing managed WireGuard peer filename does not match its IP');
        descriptors.push(peer);
    }
    const routerIds = new Set(); const publicKeys = new Set(); const addresses = new Set();
    for (const peer of descriptors) {
        if (routerIds.has(peer.routerId) || publicKeys.has(peer.publicKey) || addresses.has(peer.ip)) {
            throw new Error('Existing managed WireGuard descriptors contain duplicate router, key, or address identities');
        }
        routerIds.add(peer.routerId); publicKeys.add(peer.publicKey); addresses.add(peer.ip);
    }
    return descriptors;
}

function validatePeerAllocations(inputPeers, inventory, { network = NETWORK, reservedCidrs = RESERVED_CIDRS } = {}) {
    if (!Array.isArray(inputPeers)) throw new Error('Peer list must be an array');
    const peers = inputPeers.map(peer => verifyDescriptor(peer, { network, reservedCidrs }));
    const keys = new Set();
    const ips = new Set();
    for (const peer of peers) {
        if (keys.has(peer.publicKey)) throw new Error('Peer list contains duplicate public keys');
        if (ips.has(peer.ip)) throw new Error('Peer list contains duplicate or overlapping AllowedIPs');
        keys.add(peer.publicKey); ips.add(peer.ip);
    }

    const descriptors = inventory.descriptors || [];
    const baseRecords = [...(inventory.records || [])];
    // The same key and exact range in multiple sources describes one allocation.
    const unique = new Map();
    for (const record of baseRecords) unique.set(`${record.publicKey || 'host'}:${record.range.start}:${record.range.end}`, record);
    baseRecords.length = 0; baseRecords.push(...unique.values());

    for (let i = 0; i < baseRecords.length; i++) {
        for (let j = i + 1; j < baseRecords.length; j++) {
            const left = baseRecords[i]; const right = baseRecords[j];
            if (rangesOverlap(left.range, right.range)) {
                throw new Error(`Existing ${left.source} and ${right.source} WireGuard allocations overlap`);
            }
        }
    }

    for (const peer of peers) {
        const descriptorMatch = descriptors.some(item => item.routerId === peer.routerId && item.ip === peer.ip && item.publicKey === peer.publicKey);
        const wanted = ipRange(`${peer.ip}/32`);
        for (const record of baseRecords) {
            if (!rangesOverlap(wanted, record.range)) continue;
            if (descriptorMatch && record.publicKey === peer.publicKey && record.range.start === wanted.start && record.range.end === wanted.end) continue;
            throw new Error(`Router ${peer.routerId} IP conflicts with an existing ${record.source} allocation`);
        }
        if (descriptorMatch && baseRecords.some(record => record.publicKey === peer.publicKey &&
            (record.range.start !== wanted.start || record.range.end !== wanted.end))) {
            throw new Error(`Router ${peer.routerId} public key has additional configured AllowedIPs; explicit reconciliation is required`);
        }
        if (!descriptorMatch && baseRecords.some(record => record.publicKey === peer.publicKey)) {
            throw new Error(`Router ${peer.routerId} public key already exists outside a matching managed descriptor`);
        }
    }
    return peers;
}

async function collectAllocationInventory() {
    const descriptors = readManagedDescriptors();
    let configText;
    try { configText = withFilesystemOperation('read-wireguard-config-for-allocation', WG_CONFIG_FILE, () => fs.readFileSync(WG_CONFIG_FILE, 'utf8')); }
    catch (error) { throw genericFilesystemFailure(error, 'Could not read the active WireGuard config; refusing peer allocation changes'); }
    const [liveText, addressText] = await Promise.all([
        run('/usr/bin/wg', ['show', INTERFACE, 'allowed-ips']),
        run('/usr/bin/ip', ['-o', '-4', 'addr', 'show', 'dev', INTERFACE])
    ]);
    const interfaceRecords = parseInterfaceAddressOutput(addressText);
    if (!interfaceRecords.some(record => record.ip === intToIp(NETWORK.firstHost))) {
        throw new Error('WireGuard interface is missing the configured host address; refusing peer allocation changes');
    }
    const records = [
        ...descriptors.map(peer => ({ publicKey: peer.publicKey, range: ipRange(`${peer.ip}/32`), source: 'managed descriptor' })),
        ...parseConfigPeerAllocations(configText),
        ...parseAllowedIpOutput(liveText, 'live interface'),
        ...interfaceRecords
    ];
    return { descriptors, records };
}

function mergePreservingDescriptors(desiredPeers, currentDescriptors) {
    const byRouter = new Map(currentDescriptors.map(peer => [peer.routerId, peer]));
    for (const peer of desiredPeers) {
        const old = byRouter.get(peer.routerId);
        if (old && (old.ip !== peer.ip || old.publicKey !== peer.publicKey)) {
            throw new Error(`Router ${peer.routerId} conflicts with its existing managed allocation; explicit reconciliation is required`);
        }
        byRouter.set(peer.routerId, peer);
    }
    return [...byRouter.values()];
}

async function writeAndApplyPeers(peers, { peersDir = PEERS_DIR, apply = applyDescriptors, verify, withLock = task => task() } = {}) {
    const snapshots = new Map();
    const createdTemps = [];
    let applyStarted = false;
    try {
        await withLock(async () => {
        for (const peer of peers) {
            const target = path.join(peersDir, `${peer.ip}.peer`);
            if (!snapshots.has(target)) snapshots.set(target, withFilesystemOperation('check-peer-descriptor-exists', target, () => fs.existsSync(target))
                ? withFilesystemOperation('snapshot-peer-descriptor', target, () => fs.readFileSync(target, 'utf8')) : null);
            const tmp = `${target}.${crypto.randomBytes(8).toString('hex')}.tmp`;
            createdTemps.push(tmp);
            withFilesystemOperation('write-peer-descriptor-temp', tmp, () => fs.writeFileSync(tmp, `${peer.routerId}\t${peer.ip}\t${peer.publicKey}\t\n`, { mode: 0o600, flag: 'wx' }));
            withFilesystemOperation('replace-peer-descriptor', tmp, () => fs.renameSync(tmp, target), target);
            createdTemps.pop();
        }
        writeApplyMarker(peersDir);
        applyStarted = true;
        });
        const status = await apply();
        if (verify) await verify();
        return status;
    } catch (error) {
        for (const tmp of createdTemps) {
            try { withFilesystemOperation('remove-incomplete-peer-descriptor-temp', tmp, () => fs.unlinkSync(tmp)); }
            catch (cleanupError) { logFilesystemFailure(cleanupError, { operation: 'cleanup-failed-peer-descriptor-temp' }); }
        }
        try {
            await withLock(async () => {
                for (const [target, previous] of snapshots) {
                    if (previous === null) {
                        try { withFilesystemOperation('remove-new-peer-descriptor-during-rollback', target, () => fs.unlinkSync(target)); }
                        catch (rollbackError) { logFilesystemFailure(rollbackError, { operation: 'rollback-remove-new-peer-descriptor' }); }
                    }
                    else {
                        const restore = `${target}.${crypto.randomBytes(8).toString('hex')}.restore`;
                        try {
                            withFilesystemOperation('write-peer-descriptor-rollback-temp', restore, () => fs.writeFileSync(restore, previous, { mode: 0o600, flag: 'wx' }));
                            withFilesystemOperation('restore-peer-descriptor', restore, () => fs.renameSync(restore, target), target);
                        }
                        catch (restoreError) {
                            logFilesystemFailure(restoreError, { operation: 'rollback-restore-peer-descriptor' });
                            error.message += '; descriptor rollback failed';
                        }
                    }
                }
                if (applyStarted) {
                    try { writeApplyMarker(peersDir); }
                    catch (rollbackError) {
                        logFilesystemFailure(rollbackError, { operation: 'rollback-write-apply-marker' });
                        error.message += '; apply marker rollback failed';
                    }
                }
            });
        } catch (rollbackError) { error.message += `; descriptor rollback lock failed: ${rollbackError.message}`; }
        if (applyStarted) {
            try { await apply(); }
            catch (rollbackError) { error.message += `; host peer rollback apply also failed: ${rollbackError.message}`; }
        }
        throw error;
    }
}

async function syncPeerDescriptors(incomingPeers, { peersDir, inventory, apply, verify, withLock } = {}) {
    const validatedIncoming = incomingPeers.map(peer => verifyDescriptor(peer));
    const seenRouters = new Set(); const seenKeys = new Set(); const seenIps = new Set();
    for (const peer of validatedIncoming) {
        if (seenRouters.has(peer.routerId) || seenKeys.has(peer.publicKey) || seenIps.has(peer.ip)) {
            throw new Error('Peer list contains duplicate router IDs, public keys, or addresses');
        }
        seenRouters.add(peer.routerId); seenKeys.add(peer.publicKey); seenIps.add(peer.ip);
    }
    const candidate = mergePreservingDescriptors(validatedIncoming, inventory.descriptors || []);
    const validated = validatePeerAllocations(candidate, inventory);
    const status = await writeAndApplyPeers(validated, { peersDir, apply, verify: verify ? () => verify(validated) : undefined, withLock });
    return { peers: validated, status };
}

async function applyPeerDescriptor(peerInput, { peersDir, inventory, apply, verify, withLock } = {}) {
    const peer = verifyDescriptor(peerInput);
    const validated = validatePeerAllocations([peer], inventory);
    const status = await writeAndApplyPeers(validated, { peersDir, apply, verify: verify ? () => verify(peer) : undefined, withLock });
    return { peer, status };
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
    let beforeMtime = 0;
    try { beforeMtime = withFilesystemOperation('inspect-watcher-status-before-apply', STATUS_FILE, () => fs.statSync(STATUS_FILE)).mtimeMs; }
    catch (error) {
        if (error.code !== 'ENOENT') logFilesystemFailure(error, { operation: 'inspect-watcher-status-before-apply' });
    }
    await run(APPLY_BIN, ['apply']);
    for (let attempt = 0; attempt < 40; attempt++) {
        try {
            const stat = withFilesystemOperation('inspect-watcher-status-after-apply', STATUS_FILE, () => fs.statSync(STATUS_FILE));
            if (stat.mtimeMs > beforeMtime) {
                const status = JSON.parse(withFilesystemOperation('read-watcher-status-after-apply', STATUS_FILE, () => fs.readFileSync(STATUS_FILE, 'utf8')));
                if (status.running !== true || status.applyBlocked === true) throw new Error('Host watcher did not confirm the interface is ready');
                return status;
            }
        } catch (error) {
            if (error.message === 'Host watcher did not confirm the interface is ready') throw error;
            if (error instanceof SyntaxError) throw new Error('Host watcher status is malformed');
            if (error.code !== 'ENOENT' && error.syscall) logFilesystemFailure(error, { operation: 'wait-for-watcher-status-file' });
        }
        await new Promise(resolve => setTimeout(resolve, 100));
    }
    throw new Error('Host watcher did not publish fresh apply status before timeout');
}

async function liveAllowedIps() {
    const output = await run('/usr/bin/wg', ['show', INTERFACE, 'allowed-ips']);
    return new Map(output.split('\n').filter(Boolean).map(line => {
        const [key, ...ips] = line.trim().split(/\s+/);
        return [key, ips.join(' ').split(/[\s,]+/).filter(Boolean)];
    }));
}

function validateRouterStatusRequest(payload) {
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw Object.assign(new Error('Router status request is malformed'), { statusCode: 400, code: 'ROUTER_STATUS_REQUEST_INVALID' });
    if (payload.host !== undefined) throw Object.assign(new Error('Router status target must be resolved from the managed peer descriptor'), { statusCode: 400, code: 'ROUTER_STATUS_TARGET_NOT_ALLOWED' });
    if (typeof payload.requestId !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(payload.requestId)) throw Object.assign(new Error('requestId must be a UUID'), { statusCode: 400, code: 'ROUTER_STATUS_REQUEST_INVALID' });
    if (typeof payload.routerId !== 'string' || !/^[A-Za-z0-9_.:-]{1,96}$/.test(payload.routerId)) throw Object.assign(new Error('routerId is invalid'), { statusCode: 400, code: 'ROUTER_STATUS_REQUEST_INVALID' });
    if (!isValidIpv4(payload.wireguardIp) || !ipInNetwork(payload.wireguardIp) || !isValidKey(payload.publicKey)) throw Object.assign(new Error('Router WireGuard identity is invalid'), { statusCode: 400, code: 'ROUTER_STATUS_REQUEST_INVALID' });
    if (typeof payload.username !== 'string' || !payload.username || payload.username.length > 100 || /[\u0000-\u001f\u007f]/.test(payload.username)) throw Object.assign(new Error('Router API username is invalid'), { statusCode: 400, code: 'ROUTER_STATUS_CREDENTIALS_INVALID' });
    if (typeof payload.password !== 'string' || !payload.password || Buffer.byteLength(payload.password) > 1024) throw Object.assign(new Error('Router API password is invalid'), { statusCode: 400, code: 'ROUTER_STATUS_CREDENTIALS_INVALID' });
    const port = Number(payload.port || 8728);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw Object.assign(new Error('Router API port is invalid'), { statusCode: 400, code: 'ROUTER_STATUS_REQUEST_INVALID' });
    return { requestId: payload.requestId, routerId: payload.routerId, wireguardIp: payload.wireguardIp,
        publicKey: payload.publicKey, username: payload.username, password: payload.password, port };
}

function routerStatusFailure(request, category, code, message) {
    const errorId = `HB-ROS-${crypto.randomUUID()}`;
    process.stderr.write(`${JSON.stringify({ event: 'routeros_live_status_failed', request_id: request.requestId,
        error_id: errorId, router_id: request.routerId, category, code })}\n`);
    return { requestId: request.requestId, routerId: request.routerId, managementReachable: false,
        errorId, errorCode: code, errorCategory: category, error: message, lastChecked: new Date().toISOString() };
}

function classifyRouterOsFailure(error) {
    const code = String(error?.code || error?.errno || '').toUpperCase();
    const message = String(error?.message || '');
    if (['ETIMEDOUT', 'ESOCKETTIMEDOUT', 'SOCKTMOUT', 'HB-ROS-TIMEOUT'].includes(code) || /connect-timeout|timed?\s*out|timeout/i.test(message)) {
        return { category: 'timeout', code: 'ROUTER_API_TIMEOUT', message: 'RouterOS management API timed out from the WireGuard host.' };
    }
    if (['ENETUNREACH', 'EHOSTUNREACH', 'EAI_AGAIN', 'ENOTFOUND'].includes(code)) {
        return { category: 'network_unreachable', code: 'ROUTER_NETWORK_UNREACHABLE', message: 'The router is not reachable through the host WireGuard network.' };
    }
    if (code === 'ECONNREFUSED') return { category: 'connection_refused', code: 'ROUTER_CONNECTION_REFUSED', message: 'The router refused the management API connection.' };
    if (/authentication|login failed|cannot log in|not authorized|invalid user|bad password|credential rejected/i.test(message)) {
        return { category: 'authentication_failure', code: 'ROUTER_API_AUTHENTICATION_FAILED', message: 'RouterOS rejected the stored management credentials.' };
    }
    if (code === 'HB-ROS-MALFORMED-RESPONSE') return { category: 'invalid_response', code: 'ROUTER_API_INVALID_RESPONSE', message: 'RouterOS returned incomplete or invalid status data.' };
    return { category: 'router_unavailable', code: 'ROUTER_API_UNAVAILABLE', message: 'RouterOS management API is unavailable.' };
}

async function collectRouterOsStatus(payload, dependencies = {}) {
    const request = validateRouterStatusRequest(payload);
    const descriptors = (dependencies.readManagedDescriptors || readManagedDescriptors)(dependencies.peersDir || PEERS_DIR);
    const peer = descriptors.find(item => item.routerId === request.routerId);
    if (!peer || peer.ip !== request.wireguardIp || peer.publicKey !== request.publicKey) {
        return routerStatusFailure(request, 'wireguard_peer_not_ready', 'ROUTER_WIREGUARD_IDENTITY_MISMATCH', 'The host has no managed WireGuard peer matching this router record.');
    }
    const allowedIps = await (dependencies.liveAllowedIps || liveAllowedIps)();
    if (!(allowedIps.get(peer.publicKey) || []).includes(`${peer.ip}/32`)) {
        return routerStatusFailure(request, 'wireguard_peer_not_ready', 'ROUTER_WIREGUARD_PEER_NOT_ACTIVE', 'The router WireGuard peer is not present with its assigned tunnel address on the live host interface.');
    }

    let RouterOSAPI = dependencies.RouterOSAPI;
    if (!RouterOSAPI) {
        try { RouterOSAPI = require('node-routeros').RouterOSAPI; }
        catch (_) { throw Object.assign(new Error('RouterOS API client is unavailable on the host agent'), { code: 'ROUTER_API_CLIENT_UNAVAILABLE' }); }
    }
    const connection = new RouterOSAPI({ host: peer.ip, user: request.username, password: request.password, port: request.port, timeout: 6 });
    let timeout;
    try {
        const check = (async () => {
            await connection.connect();
            const [identityRows, resourceRows, sessionRows, interfaceRows] = await Promise.all([
                connection.write('/system/identity/print'), connection.write('/system/resource/print'),
                connection.write('/ip/hotspot/active/print'), connection.write('/interface/print')
            ]);
            const identity = identityRows?.[0]; const resource = resourceRows?.[0];
            const totalMemory = Number.parseInt(resource?.['total-memory'], 10);
            const freeMemory = Number.parseInt(resource?.['free-memory'], 10);
            if (!identity?.name || !resource?.version || !Array.isArray(sessionRows) || !Array.isArray(interfaceRows) ||
                !Number.isFinite(totalMemory) || totalMemory <= 0 || !Number.isFinite(freeMemory) || freeMemory < 0) {
                throw Object.assign(new Error('RouterOS telemetry response is incomplete'), { code: 'HB-ROS-MALFORMED-RESPONSE' });
            }
            return { requestId: request.requestId, routerId: request.routerId, managementReachable: true,
                identity: identity.name, isOnline: true, uptime: resource.uptime || null, version: resource.version,
                cpu: Number.isFinite(Number(resource['cpu-load'])) ? Number(resource['cpu-load']) : null,
                memory: Math.round(((totalMemory - freeMemory) / totalMemory) * 100),
                activeUsers: sessionRows.length, interfaces: interfaceRows.filter(item => String(item.disabled).toLowerCase() !== 'true').length,
                totalInterfaces: interfaceRows.length, platform: resource.platform || null,
                boardName: resource['board-name'] || null, lastChecked: new Date().toISOString() };
        })();
        const deadline = new Promise((_, reject) => {
            timeout = setTimeout(() => reject(Object.assign(new Error('RouterOS API request timed out'), { code: 'HB-ROS-TIMEOUT' })), 8000);
            if (timeout.unref) timeout.unref();
        });
        return await Promise.race([check, deadline]).catch(error => {
            const failure = classifyRouterOsFailure(error);
            return routerStatusFailure(request, failure.category, failure.code, failure.message);
        });
    } finally {
        if (timeout) clearTimeout(timeout);
        try { if (connection && typeof connection.close === 'function') connection.close(); } catch (_) { /* socket already closed */ }
    }
}

async function performRouterOsStatus(payload, dependencies = {}) {
    const request = validateRouterStatusRequest(payload);
    // The request fingerprint is HMACed, never logged or persisted. It lets a
    // duplicated in-flight delivery share one read-only API check.
    const fingerprint = crypto.createHmac('sha256', HMAC_SECRET).update(JSON.stringify(request)).digest('hex');
    const existing = routerStatusInFlight.get(request.requestId);
    if (existing) {
        if (existing.fingerprint !== fingerprint) throw Object.assign(new Error('requestId was reused for a different router status request'), { statusCode: 409, code: 'ROUTER_STATUS_REQUEST_ID_CONFLICT' });
        return existing.promise;
    }
    const promise = collectRouterOsStatus(request, dependencies);
    routerStatusInFlight.set(request.requestId, { fingerprint, promise });
    try { return await promise; }
    finally { if (routerStatusInFlight.get(request.requestId)?.promise === promise) routerStatusInFlight.delete(request.requestId); }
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
        writeApplyMarker(peersDir);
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
        try { writeApplyMarker(peersDir); } catch (_) { /* preserve primary apply failure */ }
        try { await apply(); }
        catch (rollbackError) { error.message += `; host peer rollback apply also failed: ${rollbackError.message}`; }
        throw error;
    }
}

function writeApplyMarker(peersDir = PEERS_DIR) {
    const marker = path.join(peersDir, '.apply');
    const temp = `${marker}.${crypto.randomBytes(8).toString('hex')}.tmp`;
    withFilesystemOperation('write-apply-marker-temp', temp,
        () => fs.writeFileSync(temp, `${Date.now()}\n`, { mode: 0o600, flag: 'wx' }));
    withFilesystemOperation('rename-apply-marker-temp', temp,
        () => fs.renameSync(temp, marker), marker);
}

async function perform(operation, payload, dependencies = {}) {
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
        fs.mkdirSync(PEERS_DIR, { recursive: true, mode: 0o700 });
        const inventory = await collectAllocationInventory();
        const result = await syncPeerDescriptors(payload.peers, {
            peersDir: PEERS_DIR,
            inventory,
            apply: applyDescriptors,
            verify: async peers => assertPeersApplied(peers, await liveAllowedIps()),
            withLock: withHostApplyLock
        });
        return { synchronized: result.peers.length, preservedExisting: result.peers.length - payload.peers.length, status: result.status };
    }
    case 'apply-peer': {
        const peer = verifyDescriptor(payload);
        withFilesystemOperation('prepare-peer-descriptor-directory', PEERS_DIR, () => fs.mkdirSync(PEERS_DIR, { recursive: true, mode: 0o700 }));
        const inventory = await collectAllocationInventory();
        for (const name of withFilesystemOperation('list-peer-descriptors-for-conflict-check', PEERS_DIR, () => fs.readdirSync(PEERS_DIR)).filter(item => item.endsWith('.peer'))) {
            const file = path.join(PEERS_DIR, name);
            const existing = withFilesystemOperation('read-peer-descriptor-for-conflict-check', file, () => fs.readFileSync(file, 'utf8')).trimEnd().split('\t');
            const conflicts = existing[0] === peer.routerId || existing[1] === peer.ip || existing[2] === peer.publicKey;
            if (conflicts && (existing[0] !== peer.routerId || existing[1] !== peer.ip || existing[2] !== peer.publicKey)) {
                throw new Error('Peer identity conflicts with an existing host-owned descriptor; explicit reconciliation is required');
            }
        }
        const result = await applyPeerDescriptor(peer, {
            peersDir: PEERS_DIR, inventory, apply: applyDescriptors,
            verify: async item => assertPeersApplied([item], await liveAllowedIps()),
            withLock: withHostApplyLock
        });
        return { peer: { routerId: peer.routerId, publicKey: peer.publicKey, ip: peer.ip }, status: result.status };
    }
    case 'remove-peer': {
        if (!isValidKey(payload.publicKey)) throw new Error('publicKey must be a canonical WireGuard key');
        const owned = await findDescriptorByKey(payload.publicKey);
        if (!owned) return { removed: false, reason: 'no-hotbando-owned-peer-descriptor' };
        const config = fs.readFileSync(WG_CONFIG_FILE, 'utf8');
        const outsideManaged = config.replace(/# BEGIN HOTBANDO MANAGED PEERS[\s\S]*?# END HOTBANDO MANAGED PEERS\n?/g, '');
        const escapedKey = payload.publicKey.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        if (new RegExp(`^\\s*PublicKey\\s*=\\s*${escapedKey}\\s*$`, 'm').test(outsideManaged)) {
            throw new Error('Peer key also appears outside the HotBando managed config block; refusing removal');
        }
        const saved = fs.readFileSync(owned.file, 'utf8');
        await withHostApplyLock(async () => {
            fs.unlinkSync(owned.file);
            writeApplyMarker(PEERS_DIR);
        });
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
            try {
                await withHostApplyLock(async () => {
                    fs.writeFileSync(temp, saved, { mode: 0o600, flag: 'wx' }); fs.renameSync(temp, owned.file);
                    writeApplyMarker(PEERS_DIR);
                });
                await run(APPLY_BIN, ['apply']);
            }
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
    case 'routeros-status': {
        const status = await performRouterOsStatus(payload, dependencies);
        process.stdout.write(`${JSON.stringify({ event: 'routeros_live_status_completed', request_id: status.requestId,
            router_id: status.routerId, management_reachable: status.managementReachable,
            error_id: status.errorId || null, error_code: status.errorCode || null, category: status.errorCategory || 'success' })}\n`);
        return status;
    }
    default: throw Object.assign(new Error('Unsupported host-agent operation'), { statusCode: 404, code: 'WG_AGENT_OPERATION_UNKNOWN' });
    }
}

function createHandler({ execute = perform } = {}) {
    return async (req, res) => {
        const send = (status, value) => { res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' }); res.end(JSON.stringify(value)); };
        let operation = 'request-validation';
        try {
            if (req.method !== 'POST' || !/^\/v1\/[a-z-]+$/.test(req.url || '')) return send(404, { success: false, code: 'NOT_FOUND', message: 'Not found' });
            operation = req.url.slice('/v1/'.length);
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
            const mutate = ['sync-peers', 'apply-peer', 'remove-peer'].includes(operation);
            const task = () => execute(operation, payload);
            const result = mutate
                ? await (mutationQueue = mutationQueue.then(task, task))
                : await task();
            return send(200, { success: true, operation, result });
        } catch (error) {
            const status = error.statusCode || 503;
            const errorId = `HB-WG-${crypto.randomUUID()}`;
            const code = error.code || 'WG_HOST_OPERATION_FAILED';
            const safeMessage = error.statusCode && error.statusCode < 500
                ? error.message
                : 'Host operation failed. Inspect the host journal using error_id.';
            const fsDiagnostic = filesystemDiagnostic(error);
            const report = {
                timestamp: new Date().toISOString(), error_id: errorId, method: req.method,
                route: req.url, operation, code,
                ...(fsDiagnostic.operation || fsDiagnostic.syscall ? { filesystem: fsDiagnostic } : {})
            };
            process.stderr.write(`${JSON.stringify(report)}\n`);
            return send(status, { success: false, error_id: errorId, code, message: safeMessage });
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
module.exports = { createHandler, perform, verifyDescriptor, writeAndApplyPeer, writeAndApplyPeers, syncPeerDescriptors,
    applyPeerDescriptor, validatePeerAllocations, parseAllowedIpOutput, parseConfigPeerAllocations,
    parseInterfaceAddressOutput, readManagedDescriptors, isValidKey, isValidIpv4, ipInNetwork,
    timingSafeEqualHex, writeApplyMarker, filesystemDiagnostic, validateRouterStatusRequest,
    collectRouterOsStatus, performRouterOsStatus, classifyRouterOsFailure,
    DEFAULT_BIND, BIND, NETWORK_CIDR, NETWORK, RESERVED_CIDRS, start };
