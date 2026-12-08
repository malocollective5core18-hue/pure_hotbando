const SERVER_PUBLIC_KEY = Buffer.alloc(32, 11).toString('base64');
process.env.WG_SERVER_PUBLIC_KEY = SERVER_PUBLIC_KEY;
process.env.WG_HOST_AGENT_URL = 'https://wg-host.example.test:9443';
process.env.WG_HOST_AGENT_HMAC_SECRET = 'b'.repeat(64);
process.env.WG_PORT = '51820';

jest.mock('../config/database', () => ({ execute: jest.fn(async () => [[]]) }));
jest.mock('../utils/logger', () => ({ info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() }));
jest.mock('../utils/wireguardHostAgentClient', () => ({ request: jest.fn() }));

const hostAgent = require('../utils/wireguardHostAgentClient');
const db = require('../config/database');
const wireguard = require('../utils/wireguard');

describe('Render to host-managed WireGuard service', () => {
    beforeEach(() => hostAgent.request.mockReset());

    test('confirms the live host identity before applying a peer and returns success only after apply confirmation', async () => {
        hostAgent.request.mockImplementation(async operation => {
            if (operation === 'server-identity') return { result: { publicKey: SERVER_PUBLIC_KEY } };
            if (operation === 'apply-peer') return { result: { peer: { routerId: 'HB-1', publicKey: 'routerKey', ip: '10.7.0.8' }, status: { running: true } } };
            throw new Error(`unexpected operation ${operation}`);
        });
        const result = await wireguard.addPeerToServer('HB-1', 'routerKey', '10.7.0.8');
        expect(result).toEqual({ success: true, applied: true, status: { running: true } });
        expect(hostAgent.request.mock.calls.map(call => call[0])).toEqual(['server-identity', 'apply-peer']);
    });

    test('does not mutate peers when configured public key differs from the live host', async () => {
        hostAgent.request.mockResolvedValue({ result: { publicKey: Buffer.alloc(32, 12).toString('base64') } });
        const result = await wireguard.addPeerToServer('HB-1', 'routerKey', '10.7.0.8');
        expect(result.success).toBe(false);
        expect(result.message).toMatch(/does not match/);
        expect(hostAgent.request).toHaveBeenCalledTimes(1);
    });

    test('reports a missing/unreachable host as not running', async () => {
        hostAgent.request.mockRejectedValue(new Error('agent timed out'));
        const status = await wireguard.getServerStatus();
        expect(status.running).toBe(false);
        expect(status.hostAgentReachable).toBe(false);
        expect(status.error).toMatch(/timed out/);
    });

    test('does not treat database heartbeat status as a live WireGuard connection', async () => {
        db.execute.mockResolvedValueOnce([[{
            router_id: 'HB-1', router_name: 'Site 1', wireguard_ip: '10.7.0.8',
            wireguard_public_key: 'routerKey', status: 'online', last_seen: new Date().toISOString(),
            wireguard_configured: 1, setup_status: 'configured'
        }]]);
        hostAgent.request.mockImplementation(async operation => operation === 'server-identity'
            ? { result: { publicKey: SERVER_PUBLIC_KEY } }
            : { result: { running: true, peerHandshakes: {}, activePeers: 0 } });
        const result = await wireguard.getWireGuardPeers();
        expect(result.peers[0].status).toBe('offline');
    });

    test('reports operational peer state only from a recent host-observed handshake', async () => {
        db.execute.mockResolvedValueOnce([[{
            router_id: 'HB-1', router_name: 'Site 1', wireguard_ip: '10.7.0.8',
            wireguard_public_key: 'routerKey', status: 'offline', last_seen: null,
            wireguard_configured: 1, setup_status: 'configured'
        }]]);
        hostAgent.request.mockImplementation(async operation => operation === 'server-identity'
            ? { result: { publicKey: SERVER_PUBLIC_KEY } }
            : { result: { running: true, peerHandshakes: { routerKey: Math.floor(Date.now() / 1000) }, activePeers: 1 } });
        const result = await wireguard.getWireGuardPeers();
        expect(result.peers[0].status).toBe('online');
        expect(result.peers[0].lastHandshakeAt).toBeTruthy();
    });

    test('a future-dated host handshake is not treated as an operational connection', async () => {
        db.execute.mockResolvedValueOnce([[{
            router_id: 'HB-1', router_name: 'Site 1', wireguard_ip: '10.7.0.8',
            wireguard_public_key: 'routerKey', status: 'online', last_seen: new Date().toISOString(),
            wireguard_configured: 1, setup_status: 'configured'
        }]]);
        hostAgent.request.mockImplementation(async operation => operation === 'server-identity'
            ? { result: { publicKey: SERVER_PUBLIC_KEY } }
            : { result: { running: true, peerHandshakes: { routerKey: Math.floor(Date.now() / 1000) + 3600 }, activePeers: 1 } });
        const result = await wireguard.getWireGuardPeers();
        expect(result.peers[0].status).toBe('offline');
    });
});
