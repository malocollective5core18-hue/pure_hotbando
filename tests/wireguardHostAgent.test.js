const { EventEmitter } = require('events');
const os = require('os');
const fs = require('fs');
const path = require('path');

process.env.WG_HOST_AGENT_HMAC_SECRET = 'a'.repeat(64);
process.env.WG_AGENT_STATE_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'hb-agent-test-'));
process.env.WG_NETWORK = '10.7.0.0/16';

const { createHandler, verifyDescriptor, writeAndApplyPeer, isValidKey, isValidIpv4, ipInNetwork } = require('../scripts/hotbando-wg-agent');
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

    test('validates canonical WireGuard keys and addresses within the tunnel network', () => {
        const key = Buffer.alloc(32, 7).toString('base64');
        expect(isValidKey(key)).toBe(true);
        expect(isValidKey(`${key}x`)).toBe(false);
        expect(isValidIpv4('10.7.0.8')).toBe(true);
        expect(isValidIpv4('999.7.0.8')).toBe(false);
        expect(ipInNetwork('10.7.0.8', '10.7.0.0/16')).toBe(true);
        expect(ipInNetwork('10.8.0.8', '10.7.0.0/16')).toBe(false);
        expect(verifyDescriptor({ routerId: 'HB-ROUTER-1', publicKey: key, ip: '10.7.0.8' })).toEqual({ routerId: 'HB-ROUTER-1', publicKey: key, ip: '10.7.0.8' });
        expect(() => verifyDescriptor({ routerId: 'HB-ROUTER-1', publicKey: key, ip: '10.8.0.8' })).toThrow(/inside configured/);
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
