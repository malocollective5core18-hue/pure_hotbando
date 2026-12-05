const express = require('express');
const request = require('supertest');

jest.mock('../config/database', () => ({ execute: jest.fn() }));
jest.mock('../utils/mikrotik', () => ({ removeUserFromRouter: jest.fn(), resolveClientMAC: jest.fn() }));
jest.mock('../services/paymentFulfillment', () => ({ fulfillOrder: jest.fn() }));
jest.mock('../middleware/security', () => ({ authRateLimit: (_req, _res, next) => next() }));
jest.mock('../controllers/hotspotController', () => ({
    helpers: { getRealClientMAC: () => null, getRealSSID: () => null, formatRemainingTime: () => '' },
    loginUser: (_req, _res) => {}, register: (_req, _res) => {}, connect: (_req, _res) => {},
    disconnect: (_req, _res) => {}, voucher: (_req, _res) => {}, getAd: (_req, _res) => {},
    getAdsList: (_req, _res) => {}, completeAd: (_req, _res) => {}, getDeviceStatus: (_req, _res) => {}
}));

const mikrotikService = require('../utils/mikrotik');
const hotspotApi = require('../routes/hotspotApi');
const captivePortal = require('../routes/captivePortal');

const historicalUser = {
    id: 31,
    mac_address: 'AA:AA:AA:AA:AA:AA',
    last_router_id: 'router-a'
};

function makeApp(session, { route = 'hotspot', destroyError = null, onDestroy = () => {} } = {}) {
    const app = express();
    app.set('trust proxy', 1);
    app.use((req, _res, next) => {
        req.session = {
            ...session,
            destroy(callback) { onDestroy(); callback(destroyError); }
        };
        next();
    });
    app.use(route === 'hotspot' ? '/api/hotspot' : '/', route === 'hotspot' ? hotspotApi : captivePortal);
    return app;
}

function verifiedCurrentSession(overrides = {}) {
    return {
        hotbando_user: historicalUser,
        mac: 'BB:BB:BB:BB:BB:BB',
        routerID: 'router-b',
        onWifi: true,
        portalIdentityVerified: true,
        portalClientIP: '10.0.0.20',
        ...overrides
    };
}

describe('hotspot logout identity and lifecycle', () => {
    beforeEach(() => {
        jest.clearAllMocks();
        mikrotikService.removeUserFromRouter.mockResolvedValue(true);
    });

    test.each([
        ['GET /api/hotspot/logout', 'get', 'hotspot', '/api/hotspot/logout'],
        ['POST /api/hotspot/logout', 'post', 'hotspot', '/api/hotspot/logout']
    ])('%s disconnects only current verified MAC, router, and IP', async (_label, method, route, path) => {
        const response = await request(makeApp(verifiedCurrentSession(), { route }))[method](path)
            .set('x-forwarded-for', '10.0.0.20');

        expect(response.status).toBe(200);
        expect(response.body).toMatchObject({ success: true, routerDisconnectStatus: 'disconnected' });
        expect(mikrotikService.removeUserFromRouter).toHaveBeenCalledTimes(1);
        expect(mikrotikService.removeUserFromRouter).toHaveBeenCalledWith('BB:BB:BB:BB:BB:BB', 'router-b', '10.0.0.20');
    });

    test.each([
        ['identity flag missing', { ...verifiedCurrentSession(), portalIdentityVerified: false }],
        ['portal client IP stale', { ...verifiedCurrentSession(), portalClientIP: '10.0.0.10' }],
        ['current MAC missing', { ...verifiedCurrentSession(), mac: null }],
        ['current router missing', { ...verifiedCurrentSession(), routerID: null }],
        ['historical identity only', { hotbando_user: historicalUser }]
    ])('GET /api/hotspot/logout destroys web session but does not disconnect when %s', async (_case, session) => {
        const response = await request(makeApp(session))
            .get('/api/hotspot/logout')
            .set('x-forwarded-for', '10.0.0.20');

        expect(response.status).toBe(200);
        expect(response.body).toMatchObject({ success: true, routerDisconnectStatus: 'not_attempted' });
        expect(mikrotikService.removeUserFromRouter).not.toHaveBeenCalled();
    });

    test('POST /api/hotspot/logout does not use historical identity when current identity is unavailable', async () => {
        const response = await request(makeApp({ hotbando_user: historicalUser }))
            .post('/api/hotspot/logout')
            .set('x-forwarded-for', '10.0.0.20');

        expect(response.status).toBe(200);
        expect(response.body).toMatchObject({ success: true, routerDisconnectStatus: 'not_attempted' });
        expect(mikrotikService.removeUserFromRouter).not.toHaveBeenCalled();
    });

    test('logout on device B cannot disconnect the same account historical device A', async () => {
        const response = await request(makeApp(verifiedCurrentSession(), { route: 'hotspot' }))
            .post('/api/hotspot/logout')
            .set('x-forwarded-for', '10.0.0.20');

        expect(response.body.success).toBe(true);
        expect(mikrotikService.removeUserFromRouter).toHaveBeenCalledWith('BB:BB:BB:BB:BB:BB', 'router-b', '10.0.0.20');
        expect(mikrotikService.removeUserFromRouter).not.toHaveBeenCalledWith('AA:AA:AA:AA:AA:AA', 'router-a');
    });

    test('RouterOS failure still destroys the web session and reports disconnect as unknown', async () => {
        mikrotikService.removeUserFromRouter.mockRejectedValue(new Error('router unavailable'));
        const destroy = jest.fn();

        const response = await request(makeApp(verifiedCurrentSession(), { onDestroy: destroy }))
            .post('/api/hotspot/logout')
            .set('x-forwarded-for', '10.0.0.20');

        expect(response.status).toBe(200);
        expect(response.body).toMatchObject({ success: true, routerDisconnectStatus: 'unknown' });
        expect(mikrotikService.removeUserFromRouter).toHaveBeenCalledTimes(1);
        expect(destroy).toHaveBeenCalledTimes(1);
    });

    test('captive portal logout uses verified current identity, not account history', async () => {
        const response = await request(makeApp(verifiedCurrentSession(), { route: 'captive' }))
            .get('/logout')
            .set('x-forwarded-for', '10.0.0.20');

        expect(response.status).toBe(200);
        expect(response.body.success).toBe(true);
        expect(mikrotikService.removeUserFromRouter).toHaveBeenCalledWith('BB:BB:BB:BB:BB:BB', 'router-b', '10.0.0.20');
    });

    test('session destruction errors are surfaced as logout failure', async () => {
        const response = await request(makeApp(verifiedCurrentSession(), { destroyError: new Error('store failed') }))
            .post('/api/hotspot/logout')
            .set('x-forwarded-for', '10.0.0.20');

        expect(response.status).toBe(500);
        expect(response.body).toMatchObject({ success: false });
    });

    test('repeated logout attempts remain idempotent at the route contract', async () => {
        const app = makeApp(verifiedCurrentSession());
        const first = await request(app).post('/api/hotspot/logout').set('x-forwarded-for', '10.0.0.20');
        const second = await request(app).post('/api/hotspot/logout').set('x-forwarded-for', '10.0.0.20');

        expect(first.body.success).toBe(true);
        expect(second.body.success).toBe(true);
        expect(mikrotikService.removeUserFromRouter).toHaveBeenCalledTimes(2);
    });
});
