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
    isValidKey, isValidIpv4, ipInNetwork, writeApplyMarker, filesystemDiagnostic,
    validateRouterStatusRequest, collectRouterOsStatus, performRouterOsStatus,
    DEFAULT_BIND, BIND, NETWORK } = require('../scripts/hotbando-wg-agent');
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
        const body = '{}';
        const headers = signedHeaders(process.env.WG_HOST_AGENT_HMAC_SECRET, 'POST', '/v1/not-real', body);
        const captured = [];
        const originalWrite = process.stderr.write;
        process.stderr.write = function write(chunk, ...args) { captured.push(String(chunk)); return true; };
        try {
            const response = await send(handler, '/v1/not-real', body, headers);
            expect(response.json.error_id).toMatch(/^HB-WG-/);
            expect(JSON.stringify(response.json)).not.toContain(process.env.WG_HOST_AGENT_HMAC_SECRET);
            expect(captured.join('')).toContain(response.json.error_id);
            expect(captured.join('')).not.toContain(process.env.WG_HOST_AGENT_HMAC_SECRET);
        } finally { process.stderr.write = originalWrite; }
    });

    test('apply-peer logs safe structured filesystem metadata for EISDIR without changing its error response', async () => {
        const operation = 'rename-apply-marker-temp';
        const source = '/test/peers/.apply.deadbeef.tmp';
        const destination = '/test/peers/.apply';
        const handlerWithFilesystemFailure = createHandler({ execute: async () => {
            throw Object.assign(new Error(`private_key=${'p'.repeat(32)}`), {
                code: 'EISDIR', syscall: 'rename', path: source, dest: destination,
                filesystemOperation: operation
            });
        } });
        const body = JSON.stringify({ routerId: 'HB-DIAG', ip: '10.77.0.9', publicKey: Buffer.alloc(32, 20).toString('base64') });
        const headers = signedHeaders(process.env.WG_HOST_AGENT_HMAC_SECRET, 'POST', '/v1/apply-peer', body);
        const captured = [];
        const originalWrite = process.stderr.write;
        process.stderr.write = function write(chunk, ...args) { captured.push(String(chunk)); return true; };
        try {
            const response = await send(handlerWithFilesystemFailure, '/v1/apply-peer', body, headers);
            expect(response.status).toBe(503);
            expect(response.json).toEqual(expect.objectContaining({
                success: false, code: 'EISDIR',
                message: 'Host operation failed. Inspect the host journal using error_id.'
            }));
            expect(Object.keys(response.json).sort()).toEqual(['code', 'error_id', 'message', 'success']);
            const report = JSON.parse(captured.join(''));
            expect(report).toEqual(expect.objectContaining({
                operation: 'apply-peer', code: 'EISDIR',
                filesystem: { operation, syscall: 'rename', code: 'EISDIR', path: source, destination }
            }));
            expect(captured.join('')).not.toContain(body);
            expect(captured.join('')).not.toContain('private_key=');
            expect(captured.join('')).not.toContain(process.env.WG_HOST_AGENT_HMAC_SECRET);
        } finally { process.stderr.write = originalWrite; }
    });

    test('writeApplyMarker creates a missing marker and replaces an existing regular marker', () => {
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hb-apply-marker-file-'));
        const marker = path.join(dir, '.apply');
        writeApplyMarker(dir);
        expect(fs.statSync(marker).isFile()).toBe(true);
        fs.writeFileSync(marker, 'previous marker\n');
        writeApplyMarker(dir);
        expect(fs.statSync(marker).isFile()).toBe(true);
        expect(fs.readFileSync(marker, 'utf8')).not.toBe('previous marker\n');
        expect(fs.readdirSync(dir)).toEqual(['.apply']);
        fs.rmSync(dir, { recursive: true, force: true });
    });

    test('writeApplyMarker reports EISDIR with rename source and destination when marker is a directory', () => {
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hb-apply-marker-dir-'));
        const marker = path.join(dir, '.apply');
        fs.mkdirSync(marker);
        let failure;
        try { writeApplyMarker(dir); } catch (error) { failure = error; }
        expect(failure).toMatchObject({
            code: 'EISDIR', syscall: 'rename', path: expect.stringMatching(/\.apply\.[a-f0-9]+\.tmp$/),
            dest: marker, filesystemOperation: 'rename-apply-marker-temp'
        });
        expect(filesystemDiagnostic(failure)).toEqual({
            operation: 'rename-apply-marker-temp', syscall: 'rename', code: 'EISDIR',
            path: failure.path, destination: marker
        });
        expect(fs.statSync(marker).isDirectory()).toBe(true);
        expect(fs.readdirSync(dir)).toContain(path.basename(failure.path));
        fs.rmSync(dir, { recursive: true, force: true });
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

describe('host-agent RouterOS live status', () => {
    const publicKey = Buffer.alloc(32, 29).toString('base64');
    const request = { requestId: '3f5b2c71-ec36-47ae-a22f-45cb8889dc01', routerId: 'HB-STATUS-1',
        wireguardIp: '10.77.0.9', publicKey, username: 'hb-api', password: 'test-only-router-password', port: 8728 };
    const dependencies = (RouterOSAPI, allowed = new Map([[publicKey, ['10.77.0.9/32']]])) => ({
        peersDir: '/test/peer-dir',
        readManagedDescriptors: () => [{ routerId: request.routerId, ip: request.wireguardIp, publicKey }],
        liveAllowedIps: async () => allowed,
        RouterOSAPI
    });

    test('checks the descriptor and live wg0 mapping before reading real-shaped RouterOS telemetry', async () => {
        const calls = [];
        class FakeRouterOSAPI {
            constructor(options) { this.options = options; calls.push({ type: 'construct', options }); }
            async connect() { calls.push({ type: 'connect' }); }
            async write(command) {
                calls.push({ type: 'read', command });
                if (command === '/system/identity/print') return [{ name: 'branch-router' }];
                if (command === '/system/resource/print') return [{ version: '7.19', uptime: '1d', 'cpu-load': '4', 'free-memory': '78.8MiB', 'total-memory': '128MiB', platform: 'MikroTik', 'board-name': 'RB2011UiAS-2HnD' }];
                if (command === '/ip/hotspot/active/print') return [{ name: 'client-1' }, { name: 'client-2' }];
                if (command === '/interface/print') return [{ name: 'ether1', disabled: 'false' }, { name: 'wlan1', disabled: 'true' }];
                throw new Error('unexpected command');
            }
            close() { calls.push({ type: 'close' }); }
        }
        const status = await collectRouterOsStatus(request, dependencies(FakeRouterOSAPI));
        expect(status).toEqual(expect.objectContaining({ requestId: request.requestId, routerId: request.routerId,
            managementReachable: true, identity: 'branch-router', version: '7.19', activeUsers: 2,
            interfaces: 1, totalInterfaces: 2, boardName: 'RB2011UiAS-2HnD' }));
        expect(calls[0].options).toEqual(expect.objectContaining({ host: request.wireguardIp,
            user: request.username, password: request.password, port: request.port }));
        expect(calls.filter(call => call.type === 'read').map(call => call.command)).toEqual([
            '/system/identity/print', '/system/resource/print', '/ip/hotspot/active/print', '/interface/print'
        ]);
        expect(calls.at(-1).type).toBe('close');
        expect(JSON.stringify(status)).not.toContain(request.password);
    });

    test('does not connect unless the managed descriptor and live WireGuard peer exactly match', async () => {
        class MustNotConnect { constructor() { throw new Error('must not connect'); } }
        const mismatch = await collectRouterOsStatus(request, {
            ...dependencies(MustNotConnect), readManagedDescriptors: () => []
        });
        expect(mismatch).toMatchObject({ managementReachable: false, errorCode: 'ROUTER_WIREGUARD_IDENTITY_MISMATCH' });
        const absent = await collectRouterOsStatus(request, dependencies(MustNotConnect, new Map()));
        expect(absent).toMatchObject({ managementReachable: false, errorCode: 'ROUTER_WIREGUARD_PEER_NOT_ACTIVE' });
    });

    test('classifies timeout and authentication failures without returning router-client error text', async () => {
        class FailingRouterOSAPI {
            constructor() {}
            async connect() { throw Object.assign(new Error(`login failed password=${request.password}`), { code: 'EACCES' }); }
            close() {}
        }
        const status = await collectRouterOsStatus(request, dependencies(FailingRouterOSAPI));
        expect(status).toMatchObject({ errorCode: 'ROUTER_API_AUTHENTICATION_FAILED', errorCategory: 'authentication_failure' });
        expect(JSON.stringify(status)).not.toContain(request.password);
        expect(require('../scripts/hotbando-wg-agent').classifyRouterOsFailure({ code: 'ETIMEDOUT' })).toMatchObject({
            code: 'ROUTER_API_TIMEOUT', category: 'timeout'
        });
    });

    test('coalesces a duplicate in-flight request and rejects request ID reuse for different credentials', async () => {
        let releaseConnect;
        let instances = 0;
        class DelayedRouterOSAPI {
            constructor() { instances += 1; }
            connect() { return new Promise(resolve => { releaseConnect = resolve; }); }
            async write(command) {
                if (command === '/system/identity/print') return [{ name: 'r' }];
                if (command === '/system/resource/print') return [{ version: '7.19', 'free-memory': '1MiB', 'total-memory': '2MiB' }];
                return [];
            }
            close() {}
        }
        const first = performRouterOsStatus(request, dependencies(DelayedRouterOSAPI));
        await new Promise(resolve => setImmediate(resolve));
        const second = performRouterOsStatus(request, dependencies(DelayedRouterOSAPI));
        await expect(performRouterOsStatus({ ...request, password: 'different-password' }, dependencies(DelayedRouterOSAPI)))
            .rejects.toMatchObject({ code: 'ROUTER_STATUS_REQUEST_ID_CONFLICT' });
        expect(instances).toBe(1);
        releaseConnect();
        await expect(Promise.all([first, second])).resolves.toEqual([
            expect.objectContaining({ managementReachable: true }), expect.objectContaining({ managementReachable: true })
        ]);
        expect(instances).toBe(1);
    });

    test('rejects caller-supplied network targets and malformed identity/credentials', () => {
        expect(() => validateRouterStatusRequest({ ...request, host: '127.0.0.1' })).toThrow(/target must be resolved/);
        expect(() => validateRouterStatusRequest({ ...request, wireguardIp: '127.0.0.1' })).toThrow(/WireGuard identity/);
        expect(() => validateRouterStatusRequest({ ...request, password: '' })).toThrow(/password/);
    });
});
