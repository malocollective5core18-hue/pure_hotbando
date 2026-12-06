const mockRouterWrites = [];
const mockRouterConnection = {
    connect: jest.fn(async () => {}),
    close: jest.fn(),
    write: jest.fn(async command => {
        mockRouterWrites.push(command);
        if (command === '/system/identity/print') return [{ name: 'Lab Router' }];
        if (command === '/system/resource/print') return [{ version: '7.15', 'board-name': 'hAP ac2' }];
        if (command === '/system/routerboard/print') return [{ serial_number: 'LAB-123', 'board-name': 'hAP ac2' }];
        return [];
    })
};

jest.mock('node-routeros', () => ({ RouterOSAPI: jest.fn(() => mockRouterConnection) }));
jest.mock('../middleware/authMiddleware', () => ({ adminAuth: (req, res, next) => next() }));
jest.mock('../utils/logger', () => ({ info: jest.fn(), warn: jest.fn(), error: jest.fn() }));
jest.mock('../config/database', () => ({ execute: jest.fn(async () => [[]]) }));
jest.mock('../utils/mikrotikDetector', () => ({}));
jest.mock('../utils/routerManager', () => ({
    inspectWanRoute: jest.fn(async () => ({ activeDefaultRoute: true, defaultRouteExists: true })),
    registerVerifiedRouter: jest.fn(async () => ({ success: true, data: { routerID: 'RT-LAB' } }))
}));
jest.mock('../utils/wireguard', () => ({
    assertServerReady: jest.fn(async () => ({ identity: { publicKey: 'SERVER-PUBLIC' }, status: { running: true } })), serverIp: '10.7.0.1',
    serverPublicIp: 'vpn.example.test', listenPort: 51820
}));
jest.mock('../utils/quickSetupWireguard', () => ({
    loadOrCreateRouterKeys: jest.fn(async () => ({
        assignedIp: '10.7.0.9', routerKeys: { publicKey: 'ROUTER-PUBLIC', privateKey: 'ROUTER-PRIVATE' }, presharedKey: ''
    })),
    provisionQuickSetup: jest.fn(async () => ({ serverStatus: { peerHandshakes: { 'ROUTER-PUBLIC': 123 } } })),
    markQuickSetupFailed: jest.fn(async () => {})
}));

const express = require('express');
const request = require('supertest');
const quickSetup = require('../routes/mikrotikSetup');
const { provisionQuickSetup, markQuickSetupFailed } = require('../utils/quickSetupWireguard');
const routerManager = require('../utils/routerManager');
const wireguardService = require('../utils/wireguard');
const app = express();
app.use(express.json());
app.use('/api/mikrotik-setup', quickSetup);

describe('quick-setup SSE success contract', () => {
    beforeEach(() => {
        jest.clearAllMocks();
        mockRouterWrites.length = 0;
        mockRouterConnection.write.mockImplementation(async command => {
            mockRouterWrites.push(command);
            if (command === '/system/identity/print') return [{ name: 'Lab Router' }];
            if (command === '/system/resource/print') return [{ version: '7.15', 'board-name': 'hAP ac2' }];
            if (command === '/system/routerboard/print') return [{ serial_number: 'LAB-123', 'board-name': 'hAP ac2' }];
            return [];
        });
        routerManager.inspectWanRoute.mockResolvedValue({ activeDefaultRoute: true, defaultRouteExists: true });
        routerManager.registerVerifiedRouter.mockResolvedValue({ success: true, data: { routerID: 'RT-LAB' } });
        provisionQuickSetup.mockResolvedValue({ serverStatus: { peerHandshakes: { 'ROUTER-PUBLIC': 123 } } });
    });

    test('does not emit success when the required provisioning stages fail', async () => {
        provisionQuickSetup.mockRejectedValue(new Error('No fresh WireGuard handshake'));
        const response = await request(app).post('/api/mikrotik-setup/configure').send({ ip: '192.0.2.9' });
        expect(response.text).toContain('event: error');
        expect(response.text).toContain('"success":false');
        expect(response.text).not.toMatch(/event: done\ndata: \{"success":true/);
        expect(markQuickSetupFailed).toHaveBeenCalledWith(expect.anything(), 'RT-LAB');
    });

    test('emits success only after the verified provisioning helper resolves', async () => {
        const response = await request(app).post('/api/mikrotik-setup/configure').send({ ip: '192.0.2.9' });
        expect(response.text).toContain('event: done');
        expect(response.text).toContain('"success":true');
        expect(provisionQuickSetup).toHaveBeenCalled();
        expect(mockRouterWrites.some(command => command.endsWith('/remove'))).toBe(false);
    });

    test('does not register or provision if WAN preflight fails', async () => {
        routerManager.inspectWanRoute.mockResolvedValue({ activeDefaultRoute: false, defaultRouteExists: true });
        const response = await request(app).post('/api/mikrotik-setup/configure').send({ ip: '192.0.2.9' });
        expect(response.text).toContain('event: error');
        expect(response.text).toContain('wan-preflight');
        expect(routerManager.registerVerifiedRouter).not.toHaveBeenCalled();
        expect(provisionQuickSetup).not.toHaveBeenCalled();
    });

    test('does not configure the router when the server interface identity is unavailable', async () => {
        wireguardService.assertServerReady.mockRejectedValueOnce(new Error('WireGuard host is not confirmed running'));
        const response = await request(app).post('/api/mikrotik-setup/configure').send({ ip: '192.0.2.1' });

        expect(response.text).toContain('WireGuard host is not confirmed running');
        expect(provisionQuickSetup).not.toHaveBeenCalled();
        expect(markQuickSetupFailed).toHaveBeenCalledWith(expect.anything(), 'RT-LAB');
    });
});
