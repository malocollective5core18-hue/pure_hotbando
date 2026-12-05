jest.mock('../utils/mikrotik', () => ({
    removeUserFromRouter: jest.fn(),
    getActiveSessions: jest.fn()
}));
jest.mock('../config/database', () => ({ execute: jest.fn() }));

const mikrotikService = require('../utils/mikrotik');
const hotspotController = require('../controllers/hotspotController');

function response() {
    return {
        statusCode: 200,
        status(code) { this.statusCode = code; return this; },
        json(body) { this.body = body; return this; }
    };
}

function request() {
    return {
        ip: '10.0.0.20',
        session: {
            hotbando_user: { id: 1, name: 'Customer', mac_address: 'AA:BB:CC:DD:EE:FF', last_router_id: 'old-router' },
            mac: 'AA:BB:CC:DD:EE:FF', routerID: 'router-current', onWifi: true,
            portalIdentityVerified: true, portalClientIP: '10.0.0.20'
        }
    };
}

describe('hotspot disconnect result contract', () => {
    beforeEach(() => jest.clearAllMocks());

    test('reports success only when RouterOS removal verifies the session is absent', async () => {
        mikrotikService.removeUserFromRouter.mockResolvedValue(true);
        const res = response();
        await hotspotController.disconnect(request(), res);
        expect(mikrotikService.removeUserFromRouter).toHaveBeenCalledWith('AA:BB:CC:DD:EE:FF', 'router-current', '10.0.0.20');
        expect(res.body).toMatchObject({ success: true, connectionStatus: 'disconnected' });
    });

    test('reports active if a verified recheck finds the session still present', async () => {
        mikrotikService.removeUserFromRouter.mockResolvedValue(false);
        mikrotikService.getActiveSessions.mockResolvedValue([
            { 'mac-address': 'AA:BB:CC:DD:EE:FF', address: '10.0.0.20' }
        ]);
        const res = response();
        await hotspotController.disconnect(request(), res);
        expect(res.statusCode).toBe(409);
        expect(res.body).toMatchObject({ success: false, connectionStatus: 'active_session', isConnectedToRouter: true });
    });

    test('treats a verified absent session after a false removal result as idempotent success', async () => {
        mikrotikService.removeUserFromRouter.mockResolvedValue(false);
        mikrotikService.getActiveSessions.mockResolvedValue([]);
        const res = response();
        await hotspotController.disconnect(request(), res);
        expect(res.body).toMatchObject({ success: true, connectionStatus: 'disconnected' });
    });

    test('returns unknown if removal and verification both fail', async () => {
        mikrotikService.removeUserFromRouter.mockResolvedValue(false);
        mikrotikService.getActiveSessions.mockRejectedValue(new Error('router timeout'));
        const res = response();
        await hotspotController.disconnect(request(), res);
        expect(res.statusCode).toBe(503);
        expect(res.body).toMatchObject({ success: false, connectionStatus: 'unknown' });
    });

    test('does not use historical user binding when current identity is missing', async () => {
        const req = request();
        req.session.portalIdentityVerified = false;
        const res = response();
        await hotspotController.disconnect(req, res);
        expect(res.statusCode).toBe(503);
        expect(res.body).toMatchObject({ success: false, connectionStatus: 'unknown' });
        expect(mikrotikService.removeUserFromRouter).not.toHaveBeenCalled();
    });
});
