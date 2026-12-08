const express = require('express');
const request = require('supertest');

const mockCreateSession = jest.fn();
const mockListSessions = jest.fn();
const mockRevokeSession = jest.fn();
const mockGetPreparationCredential = jest.fn();
const mockGetRegistrationCredential = jest.fn();
const mockGetRegistrationVerification = jest.fn();
jest.mock('../services/routerProvisioningSessions', () => ({
    createSession: (...args) => mockCreateSession(...args),
    listSessions: (...args) => mockListSessions(...args),
    revokeSession: (...args) => mockRevokeSession(...args),
    getPreparationCredential: (...args) => mockGetPreparationCredential(...args),
    getRegistrationCredential: (...args) => mockGetRegistrationCredential(...args),
    getRegistrationVerification: (...args) => mockGetRegistrationVerification(...args)
}));
const mockCreatePendingRotation = jest.fn();
const mockGetRouterCredentialSet = jest.fn();
jest.mock('../services/routerCredentials', () => ({ createPendingRotation: (...args) => mockCreatePendingRotation(...args), getRouterCredentialSet: (...args) => mockGetRouterCredentialSet(...args) }));
const mockGenerateBootstrapScript = jest.fn(() => '# one-time bootstrap');
const mockGenerateWaitScript = jest.fn(() => '# router rotation script');
const mockGenerateRegistrationScript = jest.fn(() => '# registration step');
jest.mock('../utils/routerProvision', () => ({
    generateBootstrapScript: (...args) => mockGenerateBootstrapScript(...args),
    generateRegistrationScript: (...args) => mockGenerateRegistrationScript(...args),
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
        preparationToken: 'P'.repeat(43), serialNumber: 'ABC123', routerId: null,
        createdAt: new Date('2026-12-06T00:00:00Z'), expiresAt: new Date('2026-12-06T00:15:00Z')
    });
    mockListSessions.mockResolvedValue([{ session_id: 'public-metadata-only', state: 'issued' }]);
    mockRevokeSession.mockResolvedValue(true);
    mockGetPreparationCredential.mockResolvedValue({ sessionId: '123e4567-e89b-42d3-a456-426614174000', preparationToken: 'P'.repeat(43), serialNumber: 'ABC123' });
    mockGetRegistrationCredential.mockResolvedValue({ sessionId: '123e4567-e89b-42d3-a456-426614174000', registrationSecret: 'S'.repeat(43), serialNumber: 'ABC123' });
    mockCreatePendingRotation.mockResolvedValue({
        credentialSet: { pollToken: 'poll-secret', heartbeatToken: 'heartbeat-secret' },
        expiresAt: new Date('2026-12-09T01:00:00Z'), router: { router_id: 'HB-ROUTER-1' }
    });
    mockGetRegistrationVerification.mockResolvedValue({ registration_verified: true, router_id: 'HB-1', setup_status: 'pending' });
    mockGetRouterCredentialSet.mockResolvedValue({ pollToken: 'p'.repeat(43), heartbeatToken: 'h'.repeat(43) });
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

    test('returns only Step 1 and keeps the registration secret server-side until preparation is verified', async () => {
        const response = await request(app).post('/api/admin/router-provisioning/sessions')
            .set('authorization', 'admin').send({ serialNumber: 'ABC123' });
        expect(response.status).toBe(201);
        expect(response.headers['cache-control']).toContain('no-store');
        expect(response.body).not.toHaveProperty('secret');
        expect(response.body.preparationScript).toBe('# one-time bootstrap');
        expect(mockCreateSession).toHaveBeenCalledWith(expect.objectContaining({ ownerId: 12, serialNumber: 'ABC123' }));
        expect(mockGenerateBootstrapScript).toHaveBeenCalledWith(expect.objectContaining({
            preparationToken: 'P'.repeat(43)
        }));
    });

    test('Step 2 script requires server-verified Step 1 and never returns a separate secret field', async () => {
        const response = await request(app).get('/api/admin/router-provisioning/sessions/123e4567-e89b-42d3-a456-426614174000/registration-script')
            .set('authorization', 'admin');
        expect(response.status).toBe(200);
        expect(response.headers['cache-control']).toContain('no-store');
        expect(response.body.script).toBe('# registration step');
        expect(response.body).not.toHaveProperty('registrationSecret');
        expect(mockGetRegistrationCredential).toHaveBeenCalledWith(expect.objectContaining({ ownerId: 12 }));
    });

    test('Step 2 remains locked when Step 1 has not been verified by the server', async () => {
        mockGetRegistrationCredential.mockRejectedValueOnce(new Error('not prepared'));
        const response = await request(app).get('/api/admin/router-provisioning/sessions/123e4567-e89b-42d3-a456-426614174000/registration-script')
            .set('authorization', 'admin');
        expect(response.status).toBe(409);
        expect(response.body.message).toMatch(/Complete and verify Step 1/);
        expect(mockGenerateRegistrationScript).not.toHaveBeenCalled();
    });

    test('server returns independently computed registration verification to the owner', async () => {
        const response = await request(app).get('/api/admin/router-provisioning/sessions/123e4567-e89b-42d3-a456-426614174000/verification')
            .set('authorization', 'admin');
        expect(response.status).toBe(200);
        expect(response.body.verification).toMatchObject({ registration_verified: true, setup_status: 'pending' });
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

    test('credential rotation stages secrets without exposing credentials or scripts to the dashboard', async () => {
        const response = await request(app).post('/api/admin/router-provisioning/routers/HB-ROUTER-1/rotate')
            .set('authorization', 'admin').send({});
        expect(response.status).toBe(200);
        expect(response.body).toMatchObject({ state: 'staged', routerId: 'HB-ROUTER-1' });
        expect(response.body).not.toHaveProperty('bootstrapScript');
        expect(response.body).not.toHaveProperty('script');
        expect(response.body).not.toHaveProperty('credentials');
        const serialized = JSON.stringify(response.body);
        expect(serialized).not.toContain('heartbeat-secret');
        expect(serialized).not.toContain('poll-secret');
    });
});
