const fs = require('fs');
const os = require('os');
const path = require('path');

const statusDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hotbando-wg-peer-status-'));
process.env.WG_STATUS_FILE = path.join(statusDir, 'status.json');
process.env.WG_SERVER_PUBLIC_KEY = Buffer.alloc(32, 6).toString('base64');

jest.mock('../config/database', () => ({ execute: jest.fn() }));
jest.mock('../utils/logger', () => ({ info: jest.fn(), warn: jest.fn(), error: jest.fn() }));

const db = require('../config/database');
const wireguard = require('../utils/wireguard');

const routerRow = {
    router_id: 'RT-1', router_name: 'Router 1', wireguard_ip: '10.7.0.2',
    wireguard_public_key: 'ROUTER-PUBLIC', status: 'online', last_seen: new Date().toISOString(),
    wireguard_configured: 1, setup_status: 'configured'
};

beforeEach(() => {
    db.execute.mockReset().mockResolvedValue([[routerRow]]);
});

afterAll(() => {
    try { fs.rmSync(statusDir, { recursive: true, force: true }); } catch (_) {}
    delete process.env.WG_STATUS_FILE;
    delete process.env.WG_SERVER_PUBLIC_KEY;
});

describe('WireGuard peer connectivity requires a real fresh handshake', () => {
    test('a fresh server-observed handshake reports online', async () => {
        fs.writeFileSync(process.env.WG_STATUS_FILE, JSON.stringify({
            running: true, peerHandshakes: { 'ROUTER-PUBLIC': Math.floor(Date.now() / 1000) - 30 }
        }));

        const result = await wireguard.getWireGuardPeers();
        expect(result.peers[0].status).toBe('online');
        expect(result.peers[0].lastHandshakeAt).toBeTruthy();
    });

    test.each([
        ['heartbeat and DB online status without any handshake', { running: true }, false],
        ['no runtime status', null, false],
        ['stale handshake', { running: true, peerHandshakes: { 'ROUTER-PUBLIC': Math.floor(Date.now() / 1000) - 181 } }, true],
        ['future handshake timestamp', { running: true, peerHandshakes: { 'ROUTER-PUBLIC': Math.floor(Date.now() / 1000) + 60 } }, false]
    ])('%s remains offline', async (_label, status, hasValidTimestamp) => {
        if (status) fs.writeFileSync(process.env.WG_STATUS_FILE, JSON.stringify(status));
        else fs.rmSync(process.env.WG_STATUS_FILE, { force: true });

        const result = await wireguard.getWireGuardPeers();
        expect(result.peers[0].status).toBe('offline');
        expect(Boolean(result.peers[0].lastHandshakeAt)).toBe(hasValidTimestamp);
    });
});
