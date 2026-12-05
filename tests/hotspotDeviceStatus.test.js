jest.mock('../utils/mikrotik', () => ({
    getRouterConnection: jest.fn()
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

describe('hotspot device active-session status', () => {
    beforeEach(() => jest.clearAllMocks());

    test('reports an active session when RouterOS MAC matches case-insensitively', async () => {
        mikrotikService.getRouterConnection.mockResolvedValue({
            write: jest.fn().mockResolvedValue([
                { 'mac-address': 'aa:bb:cc:dd:ee:ff', address: '10.0.0.20' }
            ])
        });
        const res = response();

        await hotspotController.getDeviceStatus({
            session: {
                mac: 'AA:BB:CC:DD:EE:FF',
                routerID: 'router-1',
                onWifi: true,
                portalIdentityVerified: true,
                portalClientIP: '10.0.0.20',
                hotbando_user: { id: 7, name: 'Customer' }
            }, ip: '10.0.0.20'
        }, res);

        expect(res.statusCode).toBe(200);
        expect(res.body).toMatchObject({ success: true, connectionStatus: 'active_session', isConnectedToRouter: true });
    });

    test('reports disconnected only after RouterOS successfully returns no matching session', async () => {
        mikrotikService.getRouterConnection.mockResolvedValue({
            write: jest.fn().mockResolvedValue([{ 'mac-address': '11:22:33:44:55:66', address: '10.0.0.21' }])
        });
        const res = response();

        await hotspotController.getDeviceStatus({
            session: {
                mac: 'AA:BB:CC:DD:EE:FF',
                routerID: 'router-1',
                onWifi: true,
                portalIdentityVerified: true,
                portalClientIP: '10.0.0.20',
                hotbando_user: { id: 7 }
            }, ip: '10.0.0.20'
        }, res);

        expect(res.body).toMatchObject({ success: true, connectionStatus: 'disconnected', isConnectedToRouter: false });
    });

    test('reports unknown when RouterOS cannot be queried', async () => {
        mikrotikService.getRouterConnection.mockRejectedValue(new Error('router B timeout'));
        const res = response();

        await hotspotController.getDeviceStatus({
            session: {
                mac: 'AA:BB:CC:DD:EE:FF',
                routerID: 'router-b',
                onWifi: true,
                portalIdentityVerified: true,
                portalClientIP: '10.0.0.20',
                hotbando_user: { id: 7 }
            }, ip: '10.0.0.20'
        }, res);

        expect(res.statusCode).toBe(503);
        expect(res.body).toMatchObject({ success: false, connectionStatus: 'unknown' });
        expect(mikrotikService.getRouterConnection).toHaveBeenCalledWith('router-b');
    });

    test('reports unknown for malformed active-session rows', async () => {
        mikrotikService.getRouterConnection.mockResolvedValue({
            write: jest.fn().mockResolvedValue([{ 'mac-address': 'AA:BB:CC:DD:EE:FF' }])
        });
        const res = response();
        await hotspotController.getDeviceStatus({
            session: {
                mac: 'AA:BB:CC:DD:EE:FF', routerID: 'router-1', onWifi: true,
                portalIdentityVerified: true, portalClientIP: '10.0.0.20', hotbando_user: { id: 7 }
            }, ip: '10.0.0.20'
        }, res);
        expect(res.statusCode).toBe(503);
        expect(res.body).toMatchObject({ success: false, connectionStatus: 'unknown' });
    });

    test.each([
        ['router identity', { mac: 'AA:BB:CC:DD:EE:FF' }],
        ['MAC identity', { routerID: 'router-1' }],
        ['invalid MAC identity', { routerID: 'router-1', mac: 'not-a-mac' }],
        ['portal verification', { routerID: 'router-1', mac: 'AA:BB:CC:DD:EE:FF', onWifi: true }],
        ['current client IP', { routerID: 'router-1', mac: 'AA:BB:CC:DD:EE:FF', onWifi: true, portalIdentityVerified: true, portalClientIP: '10.0.0.99' }]
    ])('reports unknown when %s is missing or stale', async (_label, identity) => {
        const res = response();
        await hotspotController.getDeviceStatus({
            session: { hotbando_user: { id: 7 }, ...identity },
            ip: '10.0.0.20'
        }, res);
        expect(res.statusCode).toBe(503);
        expect(res.body).toMatchObject({ success: false, connectionStatus: 'unknown' });
        expect(mikrotikService.getRouterConnection).not.toHaveBeenCalled();
    });

    test('does not match an old session on the same router when the current client IP differs', async () => {
        mikrotikService.getRouterConnection.mockResolvedValue({
            write: jest.fn().mockResolvedValue([
                { 'mac-address': 'AA:BB:CC:DD:EE:FF', address: '10.0.0.21' }
            ])
        });
        const res = response();
        await hotspotController.getDeviceStatus({
            session: {
                mac: 'AA:BB:CC:DD:EE:FF', routerID: 'router-1', onWifi: true,
                portalIdentityVerified: true, portalClientIP: '10.0.0.20', hotbando_user: { id: 7 }
            },
            ip: '10.0.0.20'
        }, res);
        expect(res.body).toMatchObject({ success: true, connectionStatus: 'disconnected', isConnectedToRouter: false });
    });
});
