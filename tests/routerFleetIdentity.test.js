const express = require('express');
const request = require('supertest');

jest.mock('../config/database', () => ({ execute: jest.fn(async () => [[]]) }));
jest.mock('../middleware/authMiddleware', () => ({ adminAuth: (req, res, next) => next() }));
jest.mock('../utils/routerManager', () => ({ registerVerifiedRouter: jest.fn() }));
jest.mock('../utils/collectorTunnel', () => ({
    setupCollectorTunnel: jest.fn(),
    responseWaiters: new Map()
}));

const db = require('../config/database');
const routerManager = require('../utils/routerManager');
const { responseWaiters } = require('../utils/collectorTunnel');
const routerFleet = require('../routes/routerFleet');

const app = express();
app.use(express.json());
app.use('/api/router-fleet', routerFleet);

describe('router fleet registration uses verified hardware identity', () => {
    let tunnel;

    beforeEach(() => {
        jest.clearAllMocks();
        responseWaiters.clear();
        routerManager.registerVerifiedRouter.mockResolvedValue({
            success: true,
            data: { routerID: 'HB-STABLE-SERIAL', routerName: 'Branch Router' }
        });
        tunnel = {
            isConnected: jest.fn(() => true),
            getHeartbeatData: jest.fn(() => ({ routers: [{
                key: '192.0.2.81:8728', host: '192.0.2.81', port: 8728, connected: true
            }] })),
            sendToCollector: jest.fn((key, message) => {
                setImmediate(() => {
                    const waiter = responseWaiters.get(message.id);
                    if (!waiter) return;
                    clearTimeout(waiter.timer);
                    responseWaiters.delete(message.id);
                    waiter.resolve({ ok: true, data: [{ serial_number: 'SERIAL-FLEET-001', 'board-name': 'hAP ac2' }] });
                });
            })
        };
        routerFleet.setTunnel(tunnel);
    });

    test('reads RouterBOARD serial through the selected collector before registering', async () => {
        const response = await request(app).post('/api/router-fleet/register').send({
            routerID: 'router-123-random',
            routerName: 'Branch Router',
            host: '192.0.2.81',
            port: 8728,
            collectorKey: 'collector-1',
            routerKey: '192.0.2.81:8728'
        });

        expect(response.status).toBe(200);
        expect(response.body.router.routerID).toBe('HB-STABLE-SERIAL');
        expect(tunnel.sendToCollector).toHaveBeenCalledWith('collector-1', expect.objectContaining({
            path: '/system/routerboard/print',
            router: '192.0.2.81:8728'
        }));
        expect(routerManager.registerVerifiedRouter).toHaveBeenCalledWith(expect.objectContaining({
            serialNumber: 'SERIAL-FLEET-001',
            host: '192.0.2.81',
            model: 'hAP ac2'
        }));
        expect(routerManager.registerVerifiedRouter.mock.calls[0][0]).not.toHaveProperty('expectedRouterID');
        expect(db.execute).not.toHaveBeenCalledWith(expect.stringMatching(/^INSERT INTO mikrotiks/i), expect.anything());
    });

    test('does not register when RouterBOARD does not return a serial', async () => {
        tunnel.sendToCollector.mockImplementation((key, message) => {
            setImmediate(() => {
                const waiter = responseWaiters.get(message.id);
                if (!waiter) return;
                clearTimeout(waiter.timer);
                responseWaiters.delete(message.id);
                waiter.resolve({ ok: true, data: [{ 'board-name': 'hAP' }] });
            });
        });

        const response = await request(app).post('/api/router-fleet/register').send({
            routerName: 'Branch Router', host: '192.0.2.81', collectorKey: 'collector-1', routerKey: '192.0.2.81:8728'
        });

        expect(response.status).toBe(409);
        expect(routerManager.registerVerifiedRouter).not.toHaveBeenCalled();
    });
});
