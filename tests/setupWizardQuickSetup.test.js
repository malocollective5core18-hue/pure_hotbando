const express = require('express');
const request = require('supertest');

jest.mock('../utils/logger', () => ({ info: jest.fn(), warn: jest.fn(), error: jest.fn() }));
jest.mock('../config/database', () => ({ execute: jest.fn(async () => [[]]) }));
jest.mock('../utils/mikrotik', () => ({ testConnection: jest.fn() }));
jest.mock('../utils/mikrotikDetector', () => ({
    verifyMikrotik: jest.fn(async () => ({
        isMikrotik: true,
        serialNumber: 'TEST-SERIAL-001',
        model: 'hAP ac2',
        firmware: '7.15',
        defaultRouteExists: true,
        activeDefaultRoute: true
    }))
}));
jest.mock('../middleware/authMiddleware', () => ({ adminAuth: (req, res, next) => next() }));
jest.mock('../utils/routerManager', () => ({
    registerVerifiedRouter: jest.fn(),
    configureRouter: jest.fn(),
    verifyConfiguration: jest.fn()
}));

const db = require('../config/database');
const routerManager = require('../utils/routerManager');
const setupWizard = require('../routes/setupWizard');

const app = express();
app.use(express.json());
app.use('/api/setup-wizard', setupWizard);

describe('setup wizard quick-setup verification contract', () => {
    beforeEach(() => {
        jest.clearAllMocks();
        routerManager.registerVerifiedRouter.mockResolvedValue({ success: true, data: { routerID: 'RT-001' } });
        routerManager.configureRouter.mockResolvedValue({
            success: true,
            config: { wifiInterface: 'wifi1' }
        });
    });

    test('does not report success when RouterOS verification fails', async () => {
        routerManager.verifyConfiguration.mockResolvedValue({
            configured: false,
            checks: { hotspotServer: 'ok', dhcp: 'not_configured' }
        });

        const response = await request(app)
            .post('/api/setup-wizard/quick-setup/RT-001')
            .send({ serverIP: '10.7.0.1', hotspotNet: '10.5.50.0', ssid: 'HotBando' });

        expect(response.status).toBe(200);
        expect(response.body).toMatchObject({ success: false, step: 5 });
        expect(response.body.verification.configured).toBe(false);
        expect(db.execute).toHaveBeenCalledWith(
            expect.stringContaining("setup_status = 'failed'"),
            ['RT-001']
        );
        expect(routerManager.verifyConfiguration).toHaveBeenCalledWith('RT-001', expect.objectContaining({
            hotspotCidr: '10.5.50.0/24',
            requireRadius: true,
            requireAccounting: true,
            requireNat: true,
            requireWifi: true,
            wifiInterface: 'wifi1',
            ssid: 'HotBando'
        }));
    });

    test('reports configured only after required verification succeeds', async () => {
        routerManager.verifyConfiguration.mockResolvedValue({ configured: true, checks: {} });

        const response = await request(app)
            .post('/api/setup-wizard/quick-setup/RT-001')
            .send({ serverIP: '10.7.0.1', hotspotNet: '10.5.50.0', ssid: 'HotBando' });

        expect(response.body.success).toBe(true);
        expect(response.body.verification.configured).toBe(true);
    });
});
