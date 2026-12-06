const express = require('express');
const request = require('supertest');

jest.mock('../config/database', () => ({ execute: jest.fn() }));
jest.mock('../utils/logger', () => ({ info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() }));

const mockFindCredential = jest.fn();
jest.mock('../services/routerCredentials', () => ({
    findRouterCredential: (...args) => mockFindCredential(...args),
    getRouterCredentialSet: jest.fn(async () => ({ configMacKey: 'c'.repeat(64) }))
}));

const mockRegisterRouter = jest.fn();
const mockProvisionRouter = jest.fn();
jest.mock('../utils/routerProvision', () => ({
    registerRouter: (...args) => mockRegisterRouter(...args),
    provisionRouter: (...args) => mockProvisionRouter(...args),
    generateProvisioningPackage: (payload) => `# HB-PROVISIONING-V1\n# HB-MAC ${'0'.repeat(128)}\n${payload}`
}));

jest.mock('../utils/mikrotik', () => ({ getRouterConnection: jest.fn(), fetchAndImportScript: jest.fn() }));
const mockGetWireguardStatus = jest.fn();
jest.mock('../utils/wireguard', () => ({ getServerStatus: (...args) => mockGetWireguardStatus(...args) }));

const db = require('../config/database');
const logger = require('../utils/logger');
const zeroTouchRouter = require('../routes/zeroTouch');
const app = express();
app.set('trust proxy', 1);
app.use((req, _res, next) => { req.requestId = 'test-router-request-id'; next(); });
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use('/api/zero-touch', zeroTouchRouter);

const ROUTER_ID = 'HB-TEST-001';
const SECRET = 's'.repeat(43);
const routerRow = { setup_status: 'pending', ssid: null, wireguard_ip: '10.7.0.9', wireguard_public_key: 'PUB' };

beforeEach(() => {
    jest.clearAllMocks();
    mockRegisterRouter.mockResolvedValue({ router: { router_id: ROUTER_ID }, script: '# wait script', pending: true });
    mockProvisionRouter.mockResolvedValue({ router: { router_id: ROUTER_ID }, script: '# full script', pending: false });
    mockFindCredential.mockImplementation(async (id, scope, token) => token === SECRET ? { routerId: id, scope } : null);
    mockGetWireguardStatus.mockResolvedValue({ running: true, peerHandshakes: {} });
    db.execute.mockImplementation(async () => [[routerRow]]);
});

const https = (call) => call.set('x-forwarded-proto', 'https');

describe('owner-issued zero-touch enrollment API', () => {
    test('requires HTTPS and body-only credentials', async () => {
        const plain = await request(app).post('/api/zero-touch/register').send({ secret: SECRET });
        expect(plain.status).toBe(426);
        const query = await https(request(app).post(`/api/zero-touch/register?secret=${SECRET}`)).send({});
        expect(query.status).toBe(400);
        expect(mockRegisterRouter).not.toHaveBeenCalled();
    });

    test('checks the expected physical serial and registers without auto-approval', async () => {
        const response = await https(request(app).post('/api/zero-touch/register'))
            .send({ secret: SECRET, serial: 'ABC-123', expected_serial: 'ABC-123' });
        expect(response.status).toBe(200);
        expect(response.headers['cache-control']).toContain('no-store');
        expect(response.headers['x-hotbando-status']).toBe('pending');
        expect(mockRegisterRouter).toHaveBeenCalledWith(expect.objectContaining({
            serial: 'ABC-123', expectedSerial: 'ABC-123', provisioningSecret: SECRET
        }));
        expect(response.text).toContain('HB-MAC');
    });

    test('rejects an invalid one-time secret generically and leaves no registration result', async () => {
        mockRegisterRouter.mockRejectedValueOnce(new Error('Provisioning credential is invalid, expired, revoked, or already used'));
        const response = await https(request(app).post('/api/zero-touch/register'))
            .send({ secret: SECRET, serial: 'ABC-123', expected_serial: 'ABC-123' });
        expect(response.status).toBe(401);
        expect(response.body.message).not.toContain(SECRET);
        expect(response.body.error_id).toMatch(/^HB-ERR-[0-9a-f-]{36}$/i);
        expect(response.body.error_code).toBe('HB_ROUTER_ENROLLMENT_CREDENTIAL_INVALID');
        expect(response.body.request_id).toBe('test-router-request-id');
    });

    test('returns a safe correlated diagnostic for registration database failures', async () => {
        mockRegisterRouter.mockRejectedValueOnce(Object.assign(new Error('column "router_id" does not exist'), {
            code: '42703', detail: 'database detail must remain server-side'
        }));
        const response = await https(request(app).post('/api/zero-touch/register'))
            .send({ secret: SECRET, serial: 'ABC-123', expected_serial: 'ABC-123' });

        expect(response.status).toBe(500);
        expect(response.body).toMatchObject({
            success: false,
            message: 'Router enrollment could not be completed',
            error_code: 'HB_ROUTER_OPERATION_FAILED',
            request_id: 'test-router-request-id'
        });
        expect(response.body.error_id).toMatch(/^HB-ERR-[0-9a-f-]{36}$/i);
        expect(JSON.stringify(response.body)).not.toContain('router_id');
        expect(JSON.stringify(response.body)).not.toContain('database detail');
        expect(logger.error).toHaveBeenCalledWith('Zero-touch router registration failed', expect.objectContaining({
            requestId: 'test-router-request-id', databaseCode: '42703',
            message: 'column "router_id" does not exist',
            detail: 'database detail must remain server-side',
            stack: expect.stringContaining('column "router_id" does not exist')
        }));
    });

    test('requires router-scoped poll credentials in POST body; GET and query tokens are rejected', async () => {
        const get = await request(app).get(`/api/zero-touch/provision/${ROUTER_ID}?credential=${SECRET}`);
        expect(get.status).toBe(405);
        const query = await https(request(app).post(`/api/zero-touch/provision?credential=${SECRET}`))
            .send({ router_id: ROUTER_ID });
        expect(query.status).toBe(400);
        const ok = await https(request(app).post('/api/zero-touch/provision'))
            .send({ router_id: ROUTER_ID, credential: SECRET });
        expect(ok.status).toBe(200);
        expect(mockFindCredential).toHaveBeenCalledWith(ROUTER_ID, 'poll', SECRET);
    });

    test('heartbeat requires an independent router-scoped credential and uses only authenticated router identity', async () => {
        const response = await https(request(app).post('/api/zero-touch/heartbeat'))
            .send({ router_id: ROUTER_ID, credential: SECRET, setup_complete: '1' });
        expect(response.status).toBe(200);
        expect(mockFindCredential).toHaveBeenCalledWith(ROUTER_ID, 'heartbeat', SECRET);
        expect(mockGetWireguardStatus).not.toHaveBeenCalled();
    });

    test('repair bearer token is POST-body-only; legacy token paths and query strings are rejected', async () => {
        const legacy = await request(app).get('/api/zero-touch/repair-script/abc123');
        expect(legacy.status).toBe(405);
        const query = await https(request(app).post('/api/zero-touch/repair-script?token=abc123')).send({});
        expect(query.status).toBe(400);
        const invalid = await https(request(app).post('/api/zero-touch/repair-script')).send({ token: 'abc123' });
        expect(invalid.status).toBe(404);
    });
});
