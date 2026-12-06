const express = require('express');
const request = require('supertest');

const mockCreateSession = jest.fn();
const mockListSessions = jest.fn();
const mockRevokeSession = jest.fn();
jest.mock('../services/routerProvisioningSessions', () => ({
    createSession: (...args) => mockCreateSession(...args),
    listSessions: (...args) => mockListSessions(...args),
    revokeSession: (...args) => mockRevokeSession(...args)
}));
const mockCreatePendingRotation = jest.fn();
jest.mock('../services/routerCredentials', () => ({ createPendingRotation: (...args) => mockCreatePendingRotation(...args) }));
const mockGenerateBootstrapScript = jest.fn(() => '# one-time bootstrap');
const mockGenerateWaitScript = jest.fn(() => '# router rotation script');
jest.mock('../utils/routerProvision', () => ({
    generateBootstrapScript: (...args) => mockGenerateBootstrapScript(...args),
    generateWaitScript: (...args) => mockGenerateWaitScript(...args)
}));
jest.mock('../utils/logger', () => ({ warn: jest.fn(), info: jest.fn(), error: jest.fn() }));

const router = require('../routes/routerProvisioningAdmin');
const app = express();
app.use(express.json());
app.use((req, _res, next) => {
    req.session = req.headers.authorization === 'admin' ? { admin_user: { id: 12, role: 'admin' } } : {};
    next();
});
app.use('/api/admin/router-provisioning', router);

beforeEach(() => {
    jest.clearAllMocks();
    mockCreateSession.mockResolvedValue({
        sessionId: '123e4567-e89b-42d3-a456-426614174000',
        secret: 'S'.repeat(43), serialNumber: 'ABC123', routerId: null,
        createdAt: new Date('2026-12-06T00:00:00Z'), expiresAt: new Date('2026-12-06T00:15:00Z')
    });
    mockListSessions.mockResolvedValue([{ session_id: 'public-metadata-only', state: 'issued' }]);
    mockRevokeSession.mockResolvedValue(true);
    mockCreatePendingRotation.mockResolvedValue({
        credentialSet: { heartbeatToken: 'heartbeat-secret', pollToken: 'poll-secret', configMacKey: 'c'.repeat(64) },
        expiresAt: new Date('2026-12-06T01:00:00Z'),
        router: { router_id: 'HB-ROUTER-1', router_name: 'Shop', wireguard_ip: '10.7.0.2' }
    });
});

describe('owner-controlled router provisioning endpoints', () => {
    test('requires admin authentication before session generation', async () => {
        const response = await request(app).post('/api/admin/router-provisioning/sessions').send({ serialNumber: 'ABC123' });
        expect(response.status).toBe(401);
        expect(mockCreateSession).not.toHaveBeenCalled();
    });

    test('returns generated secret once with no-store headers and binds it to the requested serial', async () => {
        const response = await request(app).post('/api/admin/router-provisioning/sessions')
            .set('authorization', 'admin').send({ serialNumber: 'ABC123' });
        expect(response.status).toBe(201);
        expect(response.headers['cache-control']).toContain('no-store');
        expect(response.body.secret).toBe('S'.repeat(43));
        expect(response.body.bootstrapScript).toBe('# one-time bootstrap');
        expect(mockCreateSession).toHaveBeenCalledWith(expect.objectContaining({ ownerId: 12, serialNumber: 'ABC123' }));
        expect(mockGenerateBootstrapScript).toHaveBeenCalledWith(expect.objectContaining({
            registrationSecret: 'S'.repeat(43), expectedSerial: 'ABC123'
        }));
    });

    test('session listing returns metadata only and revocation is owner authenticated', async () => {
        const list = await request(app).get('/api/admin/router-provisioning/sessions').set('authorization', 'admin');
        expect(list.status).toBe(200);
        expect(list.body.sessions[0]).not.toHaveProperty('secret');
        expect(list.headers['cache-control']).toContain('no-store');
        const revoke = await request(app).post('/api/admin/router-provisioning/sessions/123e4567-e89b-42d3-a456-426614174000/revoke')
            .set('authorization', 'admin').send({});
        expect(revoke.status).toBe(200);
        expect(mockRevokeSession).toHaveBeenCalledWith(expect.objectContaining({ ownerId: 12 }));
    });

    test('credential rotation returns a script but never serializes the raw credential object', async () => {
        const response = await request(app).post('/api/admin/router-provisioning/routers/HB-ROUTER-1/rotate')
            .set('authorization', 'admin').send({});
        expect(response.status).toBe(200);
        expect(response.body.bootstrapScript).toBe('# router rotation script');
        expect(response.body).not.toHaveProperty('credentials');
        const serialized = JSON.stringify(response.body);
        expect(serialized).not.toContain('heartbeat-secret');
        expect(serialized).not.toContain('poll-secret');
    });
});
