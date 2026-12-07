jest.mock('../config/database', () => ({ execute: jest.fn() }));
jest.mock('../utils/mikrotik', () => ({}));
jest.mock('../utils/hotspotSessionsSupport', () => ({ hasHotspotSessions: jest.fn(), routerCustomerCountSql: jest.fn() }));
jest.mock('../utils/wireguard', () => ({
    addPeerToServer: jest.fn(),
    removePeerFromServer: jest.fn()
}));

const db = require('../config/database');
const wireguard = require('../utils/wireguard');
const controller = require('../controllers/adminController');

function response() {
    return {
        statusCode: 200,
        status(code) { this.statusCode = code; return this; },
        json(body) { this.body = body; return this; }
    };
}

beforeEach(() => jest.clearAllMocks());

describe('router WireGuard lifecycle synchronization', () => {
    test('suspension removes the managed live peer before changing router status', async () => {
        db.execute.mockResolvedValueOnce([[{
            id: 7, router_id: 'HB-7', status: 'online', setup_status: 'configured',
            wireguard_ip: '10.77.0.7', wireguard_public_key: 'router-pub'
        }]]).mockResolvedValueOnce([{ affectedRows: 1 }, []]);
        wireguard.removePeerFromServer.mockResolvedValue({ success: true, removed: true });
        const res = response();

        await controller.updateRouter({ params: { id: '7' }, body: { status: 'maintenance' } }, res);

        expect(wireguard.removePeerFromServer).toHaveBeenCalledWith('router-pub');
        expect(db.execute.mock.calls[1][0]).toMatch(/UPDATE mikrotiks SET/);
        expect(res.body.success).toBe(true);
    });

    test('refuses suspension when peer ownership or host removal is unverified', async () => {
        db.execute.mockResolvedValueOnce([[{
            id: 7, router_id: 'HB-7', status: 'online', setup_status: 'configured',
            wireguard_ip: '10.77.0.7', wireguard_public_key: 'router-pub'
        }]]);
        wireguard.removePeerFromServer.mockResolvedValue({ success: true, removed: false });
        const res = response();

        await controller.updateRouter({ params: { id: '7' }, body: { status: 'maintenance' } }, res);

        expect(res.statusCode).toBe(409);
        expect(db.execute).toHaveBeenCalledTimes(1);
    });

    test('resume reapplies the same peer and leaves status offline pending a fresh handshake', async () => {
        db.execute.mockResolvedValueOnce([[{
            id: 7, router_id: 'HB-7', status: 'maintenance', setup_status: 'configured',
            wireguard_ip: '10.77.0.7', wireguard_public_key: 'router-pub'
        }]]).mockResolvedValueOnce([{ affectedRows: 1 }, []]);
        wireguard.addPeerToServer.mockResolvedValue({ success: true, applied: true });
        const res = response();

        await controller.updateRouter({ params: { id: '7' }, body: { status: 'online' } }, res);

        expect(wireguard.addPeerToServer).toHaveBeenCalledWith('HB-7', 'router-pub', '10.77.0.7');
        expect(db.execute.mock.calls[1][1][5]).toBe('offline');
        expect(res.body.success).toBe(true);
    });

    test('deletion refuses to remove a configured router before managed peer removal succeeds', async () => {
        db.execute.mockResolvedValueOnce([[{
            id: 7, router_id: 'HB-7', setup_status: 'configured', wireguard_public_key: 'router-pub'
        }]]);
        wireguard.removePeerFromServer.mockResolvedValue({ success: true, removed: false });
        const res = response();

        await controller.deleteRouter({ params: { id: '7' } }, res);

        expect(res.statusCode).toBe(409);
        expect(db.execute).toHaveBeenCalledTimes(1);
    });

    test('deletion removes the managed peer before deleting the router row', async () => {
        db.execute.mockResolvedValueOnce([[{
            id: 7, router_id: 'HB-7', setup_status: 'configured', wireguard_public_key: 'router-pub'
        }]]).mockResolvedValueOnce([{ affectedRows: 1 }, []]);
        wireguard.removePeerFromServer.mockResolvedValue({ success: true, removed: true });
        const res = response();

        await controller.deleteRouter({ params: { id: '7' } }, res);

        expect(wireguard.removePeerFromServer).toHaveBeenCalledWith('router-pub');
        expect(db.execute.mock.calls[1][0]).toMatch(/DELETE FROM mikrotiks/);
        expect(res.body.success).toBe(true);
    });
});
