const { EventEmitter } = require('events');
const os = require('os');
const fs = require('fs');
const path = require('path');

process.env.WG_HOST_AGENT_HMAC_SECRET = 'a'.repeat(64);
process.env.WG_AGENT_STATE_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'hb-agent-test-'));
process.env.WG_NETWORK = '10.77.0.0/24';
process.env.WG_PEERS_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'hb-agent-peers-'));

const { createHandler, verifyDescriptor, writeAndApplyPeer, syncPeerDescriptors, applyPeerDescriptor,
    validatePeerAllocations, parseAllowedIpOutput, parseConfigPeerAllocations, parseInterfaceAddressOutput,
    isValidKey, isValidIpv4, ipInNetwork, safeErrorDiagnostic, DEFAULT_BIND, BIND, NETWORK } = require('../scripts/hotbando-wg-agent');
const { signedHeaders } = require('../utils/wireguardHostAgentClient');

async function send(handler, pathname, body, headers) {
    const req = new EventEmitter();
    Object.assign(req, { method: 'POST', url: pathname, headers });
    let status; let responseBody;
    const res = { writeHead(code) { status = code; }, end(value) { responseBody = value; } };
    const pending = handler(req, res);
    req.emit('data', Buffer.from(body)); req.emit('end');
    await pending;
    return { status, json: JSON.parse(responseBody) };
}

describe('WireGuard host-agent authentication and validation', () => {
    const handler = createHandler();
    afterAll(() => {
        fs.rmSync(process.env.WG_AGENT_STATE_DIR, { recursive: true, force: true });
        fs.rmSync(process.env.WG_PEERS_DIR, { recursive: true, force: true });
        delete process.env.WG_AGENT_STATE_DIR;
    });

    test('rejects unsigned and incorrectly signed requests', async () => {
        const body = '{}';
        const headers = signedHeaders(process.env.WG_HOST_AGENT_HMAC_SECRET, 'POST', '/v1/not-real', body);
        headers['x-hotbando-signature'] = '0'.repeat(64);
        const response = await send(handler, '/v1/not-real', body, headers);
        expect(response.status).toBe(401);
        expect(response.json.code).toBe('AUTH_SIGNATURE_INVALID');
    });

    test('accepts a valid signature once and rejects replayed nonce', async () => {
        const body = '{}';
        const headers = signedHeaders(process.env.WG_HOST_AGENT_HMAC_SECRET, 'POST', '/v1/not-real', body);
        const first = await send(handler, '/v1/not-real', body, headers);
        expect(first.status).toBe(404);
        expect(first.json.code).toBe('WG_AGENT_OPERATION_UNKNOWN');
        const replay = await send(handler, '/v1/not-real', body, headers);
        expect(replay.status).toBe(409);
        expect(replay.json.code).toBe('AUTH_REPLAY_DETECTED');
    });

    test('error diagnostics include an error ID without exposing the HMAC secret', async () => {
        const body = JSON.stringify({ requestId: 'request-trace-test-01' });
        const headers = signedHeaders(process.env.WG_HOST_AGENT_HMAC_SECRET, 'POST', '/v1/not-real', body);
        const captured = [];
        const originalWrite = process.stderr.write;
        process.stderr.write = function write(chunk, ...args) { captured.push(String(chunk)); return true; };
        try {
            const response = await send(handler, '/v1/not-real', body, headers);
            expect(response.json.error_id).toMatch(/^HB-WG-/);
            expect(response.json.operation).toBe('not-real');
            expect(response.json.failed_stage).toBe('dispatch-operation');
            expect(response.json.request_id).toBe('request-trace-test-01');
            expect(response.json.timestamp).toMatch(/^\d{4}-\d\d-\d\dT/);
            expect(response.json.original_error.code).toBe('WG_AGENT_OPERATION_UNKNOWN');
            expect(JSON.stringify(response.json)).not.toContain(process.env.WG_HOST_AGENT_HMAC_SECRET);
            expect(captured.join('')).toContain(response.json.error_id);
            expect(captured.join('')).toContain('request-trace-test-01');
            expect(captured.join('')).not.toContain(process.env.WG_HOST_AGENT_HMAC_SECRET);
        } finally { process.stderr.write = originalWrite; }
    });

    test('system command diagnostics retain failed stage and OS error while redacting secrets', () => {
        const systemError = Object.assign(new Error(`Command failed: /usr/bin/wg show wg0 public-key; hmac_secret=${process.env.WG_HOST_AGENT_HMAC_SECRET}`), {
            code: 1, errno: -13, syscall: 'spawn', path: '/usr/bin/wg'
        });
        const diagnostic = safeErrorDiagnostic(systemError, {
            operation: 'server-identity', stage: 'read-wireguard-server-public-key', timestamp: '2026-12-08T12:00:00.000Z'
        });
        expect(diagnostic.category).toBe('subprocess-nonzero-exit');
        expect(diagnostic.operation).toBe('server-identity');
        expect(diagnostic.failed_stage).toBe('read-wireguard-server-public-key');
        expect(diagnostic.original_error.code).toBe('1');
        expect(diagnostic.original_error.syscall).toBe('spawn');
        expect(diagnostic.original_error.path).toBe('/usr/bin/wg');
        expect(diagnostic.original_error.message).not.toContain(process.env.WG_HOST_AGENT_HMAC_SECRET);
    });

    test('validates canonical WireGuard keys and addresses within the tunnel network', () => {
        const key = Buffer.alloc(32, 7).toString('base64');
        expect(isValidKey(key)).toBe(true);
        expect(isValidKey(`${key}x`)).toBe(false);
        expect(isValidIpv4('10.77.0.3')).toBe(true);
        expect(isValidIpv4('999.77.0.3')).toBe(false);
        expect(ipInNetwork('10.77.0.3')).toBe(true);
        expect(ipInNetwork('10.77.1.3')).toBe(false);
        expect(verifyDescriptor({ routerId: 'HB-ROUTER-1', publicKey: key, ip: '10.77.0.3' })).toEqual({ routerId: 'HB-ROUTER-1', publicKey: key, ip: '10.77.0.3' });
        expect(() => verifyDescriptor({ routerId: 'HB-ROUTER-1', publicKey: key, ip: '10.77.1.3' })).toThrow(/inside configured/);
        expect(() => verifyDescriptor({ routerId: 'HB-ROUTER-1', publicKey: key, ip: '10.77.0.1' })).toThrow(/reserved/);
        expect(() => verifyDescriptor({ routerId: 'HB-ROUTER-1', publicKey: key, ip: '10.77.0.2' })).toThrow(/reserved/);
        expect(() => verifyDescriptor({ routerId: 'HB-ROUTER-1', publicKey: key, ip: '10.77.0.999' })).toThrow(/inside configured/);
        expect(DEFAULT_BIND).toBe('127.0.0.1');
        expect(BIND).toBe('127.0.0.1');
        expect(NETWORK.cidr).toBe('10.77.0.0/24');
    });

    test('rejects malformed network configuration at startup', () => {
        const { execFileSync } = require('child_process');
        const script = "process.env.WG_NETWORK='10.77.1.1/24'; require('./scripts/hotbando-wg-agent')";
        expect(() => execFileSync(process.execPath, ['-e', script], { cwd: path.join(__dirname, '..'), stdio: 'ignore' })).toThrow();
    });

    test('parses live, config, and interface allocations including broad AllowedIPs', () => {
        const key = Buffer.alloc(32, 11).toString('base64');
        expect(parseAllowedIpOutput(`${key} 10.77.0.2/32 10.77.0.8/32`, 'live')).toHaveLength(2);
        expect(parseConfigPeerAllocations(`[Peer]\nPublicKey = ${key}\nAllowedIPs = 10.77.0.0/24\n`)).toHaveLength(1);
        expect(parseInterfaceAddressOutput('2: wg0 inet 10.77.0.1/24 scope global wg0')[0].ip).toBe('10.77.0.1');
    });

    test('rejects allocations that overlap an existing broad or unmanaged allocation', () => {
        const key = Buffer.alloc(32, 12).toString('base64');
        const other = Buffer.alloc(32, 13).toString('base64');
        const inventory = { descriptors: [], records: [{ publicKey: key, range: { start: 10 * 16777216 + 77 * 65536, end: 10 * 16777216 + 77 * 65536 + 255 }, source: 'unmanaged live peer' }] };
        expect(() => validatePeerAllocations([{ routerId: 'HB-NEW', publicKey: other, ip: '10.77.0.3' }], inventory)).toThrow(/conflicts/);
        expect(parseAllowedIpOutput(`${key} 10.77.0.2/32,10.77.0.0/24`, 'live')).toHaveLength(2);
        expect(() => validatePeerAllocations([
            { routerId: 'HB-A', publicKey: other, ip: '10.77.0.3' },
            { routerId: 'HB-B', publicKey: other, ip: '10.77.0.4' }
        ], { descriptors: [], records: [] })).toThrow(/duplicate public keys/);
        expect(() => validatePeerAllocations([
            { routerId: 'HB-A', publicKey: other, ip: '10.77.0.3' },
            { routerId: 'HB-B', publicKey: key, ip: '10.77.0.3' }
        ], { descriptors: [], records: [] })).toThrow(/duplicate or overlapping AllowedIPs/);
    });

    test('bulk validation completes before writes and successful sync preserves prior descriptors', async () => {
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hb-peer-bulk-'));
        const existing = { routerId: 'HB-OLD', ip: '10.77.0.3', publicKey: Buffer.alloc(32, 14).toString('base64') };
        const newPeer = { routerId: 'HB-NEW', ip: '10.77.0.4', publicKey: Buffer.alloc(32, 15).toString('base64') };
        const reservationKey = Buffer.alloc(32, 16).toString('base64');
        const inventory = { descriptors: [existing], records: [
            { publicKey: existing.publicKey, range: { start: 10 * 16777216 + 77 * 65536 + 3, end: 10 * 16777216 + 77 * 65536 + 3 }, source: 'managed descriptor' },
            { publicKey: reservationKey, range: { start: 10 * 16777216 + 77 * 65536 + 2, end: 10 * 16777216 + 77 * 65536 + 2 }, source: 'unmanaged live peer' },
            { publicKey: null, range: { start: 10 * 16777216 + 77 * 65536 + 1, end: 10 * 16777216 + 77 * 65536 + 1 }, source: 'interface' }
        ] };
        const apply = jest.fn().mockResolvedValue({ running: true });
        await expect(syncPeerDescriptors([newPeer, { ...newPeer, routerId: 'HB-BAD', ip: '10.77.0.2' }], { peersDir: dir, inventory, apply }))
            .rejects.toThrow(/reserved/);
        expect(fs.readdirSync(dir)).toEqual([]);
        const existingFile = path.join(dir, '10.77.0.3.peer');
        fs.writeFileSync(existingFile, `${existing.routerId}\t${existing.ip}\t${existing.publicKey}\t\n`, { mode: 0o600 });
        const result = await syncPeerDescriptors([newPeer], { peersDir: dir, inventory, apply });
        expect(result.peers.map(peer => peer.ip).sort()).toEqual(['10.77.0.3', '10.77.0.4']);
        expect(fs.existsSync(existingFile)).toBe(true);
        expect(fs.existsSync(path.join(dir, '10.77.0.4.peer'))).toBe(true);
        expect(fs.existsSync(path.join(dir, '.apply'))).toBe(true);
        expect(apply).toHaveBeenCalledTimes(1);
        fs.rmSync(dir, { recursive: true, force: true });
    });

    test('batch descriptors are written under the injected shared watcher lock', async () => {
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hb-peer-lock-'));
        const key = Buffer.alloc(32, 18).toString('base64');
        const peer = { routerId: 'HB-LOCK', ip: '10.77.0.5', publicKey: key };
        const inventory = { descriptors: [], records: [] };
        const calls = [];
        await syncPeerDescriptors([peer], {
            peersDir: dir, inventory,
            withLock: async task => { calls.push('lock-acquired'); const result = await task(); calls.push('lock-released'); return result; },
            apply: async () => { calls.push('apply'); return { running: true }; }
        });
        expect(calls).toEqual(['lock-acquired', 'lock-released', 'apply']);
        fs.rmSync(dir, { recursive: true, force: true });
    });

    test('single peer apply rejects the existing MikroTik address without writing', async () => {
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hb-peer-single-'));
        const router = { routerId: 'HB-ROUTER-2', ip: '10.77.0.2', publicKey: Buffer.alloc(32, 17).toString('base64') };
        await expect(applyPeerDescriptor(router, { peersDir: dir, inventory: { descriptors: [], records: [] }, apply: async () => ({}) }))
            .rejects.toThrow(/reserved/);
        expect(fs.readdirSync(dir)).toEqual([]);
        fs.rmSync(dir, { recursive: true, force: true });
    });

    test('failed host apply restores or removes the descriptor and reports rollback failure', async () => {
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hb-peer-rollback-'));
        const peer = { routerId: 'HB-ROLLBACK-1', publicKey: Buffer.alloc(32, 9).toString('base64'), ip: '10.7.0.9' };
        const target = path.join(dir, `${peer.ip}.peer`);
        const apply = jest.fn().mockRejectedValueOnce(new Error('watcher refused')).mockResolvedValueOnce('restored');
        await expect(writeAndApplyPeer({ peer, peersDir: dir, apply, verify: async () => {} })).rejects.toThrow('watcher refused');
        expect(fs.existsSync(target)).toBe(false);
        expect(apply).toHaveBeenCalledTimes(2);

        const previous = 'HB-ROLLBACK-1\t10.7.0.9\tOLD_PUBLIC_KEY\t\n';
        fs.writeFileSync(target, previous, { mode: 0o600 });
        const failingRollback = jest.fn().mockRejectedValueOnce(new Error('watcher refused')).mockRejectedValueOnce(new Error('watcher unavailable'));
        await expect(writeAndApplyPeer({ peer, peersDir: dir, apply: failingRollback, verify: async () => {} }))
            .rejects.toThrow(/watcher refused; host peer rollback apply also failed: watcher unavailable/);
        expect(fs.readFileSync(target, 'utf8')).toBe(previous);
        fs.rmSync(dir, { recursive: true, force: true });
    });
});
