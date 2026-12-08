const express = require('express');
const request = require('supertest');

jest.mock('../config/database', () => ({ execute: jest.fn() }));
jest.mock('../utils/logger', () => ({ info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() }));

const mockFindCredential = jest.fn();
jest.mock('../services/routerCredentials', () => ({
    findRouterCredential: (...args) => mockFindCredential(...args),
    getRouterCredentialSet: jest.fn(async () => ({ configMacKey: 'c'.repeat(64) }))
}));

const mockVerifyPreparation = jest.fn();
jest.mock('../services/routerProvisioningSessions', () => ({ verifyPreparation: (...args) => mockVerifyPreparation(...args) }));

const mockRegisterRouter = jest.fn();
const mockConnectRouter = jest.fn();
const mockProvisionRouter = jest.fn();
jest.mock('../utils/routerProvision', () => ({
    ...jest.requireActual('../utils/routerProvision'),
    registerRouter: (...args) => mockRegisterRouter(...args),
    connectRouter: (...args) => mockConnectRouter(...args),
    provisionRouter: (...args) => mockProvisionRouter(...args)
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
const SESSION_ID = '123e4567-e89b-42d3-a456-426614174000';
const SECRET = 's'.repeat(43);
const routerRow = { setup_status: 'pending', ssid: null, wireguard_ip: '10.7.0.9', wireguard_public_key: 'PUB' };

beforeEach(() => {
    jest.clearAllMocks();
    mockRegisterRouter.mockResolvedValue({ router: { router_id: ROUTER_ID }, script: '# HOTBANDO-PENDING-ROUTER-V1\n# wait script', pending: true });
    mockConnectRouter.mockResolvedValue({ router: { router_id: ROUTER_ID }, status: 'configuring' });
    mockVerifyPreparation.mockResolvedValue({ sessionId: SESSION_ID, serialNumber: 'ABC-123', verifiedAt: new Date() });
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

    test('preparation endpoint verifies hardware facts on the server and has no registration side effect', async () => {
        const response = await https(request(app).post('/api/zero-touch/prepare')).send({
            session_id: SESSION_ID, preparation_token: 'p'.repeat(43), serial: 'ABC-123',
            identity: 'Site Router', model: 'RB5009', firmware: '7.19.1', routeros_version: '7.19.1'
        });
        expect(response.status).toBe(200);
        expect(response.text).toContain('# HOTBANDO-PREPARATION-VERIFIED-V1');
        expect(mockVerifyPreparation).toHaveBeenCalledWith(expect.objectContaining({
            sessionId: SESSION_ID, serialNumber: 'ABC-123', routerOsVersion: '7.19.1'
        }));
        expect(mockRegisterRouter).not.toHaveBeenCalled();
    });

    test('preparation errors keep the logger receiver and return a correlated response instead of hanging', async () => {
        mockVerifyPreparation.mockRejectedValueOnce(Object.assign(
            new Error('RouterOS 7.19 or newer is required for certificate-verified enrollment'),
            { code: 'HB_ROUTEROS_VERSION_UNSUPPORTED' }
        ));
        logger.warn.mockImplementation(function () {
            'use strict';
            expect(this).toBe(logger);
        });

        const response = await https(request(app).post('/api/zero-touch/prepare')).send({
            session_id: SESSION_ID, preparation_token: 'p'.repeat(43), serial: 'ABC-123',
            identity: 'Site Router', model: 'RB5009', firmware: '7.18.2', routeros_version: '7.18.2'
        });

        expect(response.status).toBe(200);
        expect(response.text).toContain('# HOTBANDO-ERROR-V1');
        expect(response.text).toContain('error_code=HB_ROUTEROS_VERSION_UNSUPPORTED');
        expect(response.text).toContain('request_id=test-router-request-id');
        expect(response.text).toMatch(/error_id=HB-ERR-[0-9a-f-]{36}/i);
        expect(response.headers['x-hotbando-error-id']).toMatch(/^HB-ERR-[0-9a-f-]{36}$/i);
        expect(response.headers['x-hotbando-error-code']).toBe('HB_ROUTEROS_VERSION_UNSUPPORTED');
        expect(response.headers['x-hotbando-outcome']).toBe('error');
        expect(logger.warn).toHaveBeenCalledWith('Router preparation verification failed', expect.objectContaining({
            requestId: 'test-router-request-id', errorCode: 'HB_ROUTEROS_VERSION_UNSUPPORTED'
        }));
        logger.warn.mockReset();
    });

    test('preparation credential errors return a traceable error marker without unlocking the success marker', async () => {
        mockVerifyPreparation.mockRejectedValueOnce(Object.assign(
            new Error('Provisioning credential is invalid, expired, revoked, or already used'),
            { code: 'HB_PREPARATION_TOKEN_MISMATCH' }
        ));
        const response = await https(request(app).post('/api/zero-touch/prepare')).send({
            session_id: SESSION_ID, preparation_token: 'p'.repeat(43), serial: 'ABC-123', routeros_version: '7.19.1'
        });

        expect(response.status).toBe(200);
        expect(response.text).toContain('# HOTBANDO-ERROR-V1');
        expect(response.text).toContain('error_code=HB_PREPARATION_TOKEN_MISMATCH');
        expect(response.text).not.toContain('# HOTBANDO-PREPARATION-VERIFIED-V1');
        expect(response.headers['x-hotbando-error-id']).toMatch(/^HB-ERR-[0-9a-f-]{36}$/i);
        expect(response.headers['x-hotbando-error-code']).toBe('HB_PREPARATION_TOKEN_MISMATCH');
    });

    test('pending status is read-only and leaves host confirmation for the package request', async () => {
        db.execute.mockResolvedValueOnce([[{ setup_status: 'pending' }]]);
        const pending = await https(request(app).post('/api/zero-touch/provision/status'))
            .send({ router_id: ROUTER_ID, credential: SECRET });
        expect(pending.status).toBe(200);
        expect(pending.headers['x-hotbando-outcome']).toBe('pending');
        expect(pending.text).toContain('# HOTBANDO-PENDING-V1');
        expect(pending.text).not.toContain('# HOTBANDO-PROVISION-READY-V1');
        expect(mockConnectRouter).not.toHaveBeenCalled();
        expect(db.execute).toHaveBeenCalledWith(
            'UPDATE mikrotiks SET last_poll_at = NOW() WHERE router_id = ?', [ROUTER_ID]
        );

        db.execute.mockResolvedValueOnce([[{ setup_status: 'configuring' }]]);
        const ready = await https(request(app).post('/api/zero-touch/provision/status'))
            .send({ router_id: ROUTER_ID, credential: SECRET });
        expect(ready.status).toBe(200);
        expect(ready.text).toContain('# HOTBANDO-PROVISION-READY-V1');
        expect(ready.text).not.toContain('full script');
    });

    test('checks the expected physical serial and starts the poll-based provisioning flow after registration', async () => {
        const response = await https(request(app).post('/api/zero-touch/register'))
            .send({ session_id: SESSION_ID, secret: SECRET, serial: 'ABC-123', expected_serial: 'ABC-123' });
        expect(response.status).toBe(200);
        expect(response.headers['cache-control']).toContain('no-store');
        expect(response.headers['x-hotbando-status']).toBe('pending');
        expect(mockRegisterRouter).toHaveBeenCalledWith(expect.objectContaining({
            sessionId: SESSION_ID, serial: 'ABC-123', expectedSerial: 'ABC-123', provisioningSecret: SECRET
        }));
        expect(mockConnectRouter).not.toHaveBeenCalled();
        expect(response.text).toContain('# HOTBANDO-REGISTRATION-VERIFIED-V1');
        expect(response.text).toContain('# HOTBANDO-PENDING-ROUTER-V1');
        expect(response.text).not.toContain('HB-MAC');
    });

    test('temporary host failure keeps enrollment pending and a later authenticated poll retries', async () => {
        const registered = await https(request(app).post('/api/zero-touch/register'))
            .send({ session_id: SESSION_ID, secret: SECRET, serial: 'ABC-123', expected_serial: 'ABC-123' });
        expect(registered.status).toBe(200);
        expect(registered.headers['x-hotbando-status']).toBe('pending');
        expect(registered.text).toContain('# HOTBANDO-PENDING-ROUTER-V1');

        db.execute.mockResolvedValueOnce([[{ setup_status: 'pending' }]]);
        const status = await https(request(app).post('/api/zero-touch/provision/status'))
            .send({ router_id: ROUTER_ID, credential: SECRET });
        expect(status.status).toBe(200);
        expect(status.text).toContain('# HOTBANDO-PENDING-V1');
        expect(mockConnectRouter).not.toHaveBeenCalled();

        mockProvisionRouter.mockRejectedValueOnce(Object.assign(new Error('host unavailable'), { code: 'WG_HOST_UNAVAILABLE' }));
        const failedPackage = await https(request(app).post('/api/zero-touch/provision'))
            .send({ router_id: ROUTER_ID, credential: SECRET });
        expect(failedPackage.text).toContain('# HOTBANDO-ERROR-V1');
        const retriedPackage = await https(request(app).post('/api/zero-touch/provision'))
            .send({ router_id: ROUTER_ID, credential: SECRET });
        expect(retriedPackage.text).toContain('# HOTBANDO-PROVISION-V1');
    });

    test('rejects an invalid one-time secret generically and leaves no registration result', async () => {
        mockRegisterRouter.mockRejectedValueOnce(new Error('Provisioning credential is invalid, expired, revoked, or already used'));
        const response = await https(request(app).post('/api/zero-touch/register'))
            .send({ session_id: SESSION_ID, secret: SECRET, serial: 'ABC-123', expected_serial: 'ABC-123' });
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
            .send({ session_id: SESSION_ID, secret: SECRET, serial: 'ABC-123', expected_serial: 'ABC-123' });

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
        expect(query.status).toBe(200);
        expect(query.headers['x-hotbando-outcome']).toBe('error');
        expect(query.text).toContain('# HOTBANDO-ERROR-V1');
        const ok = await https(request(app).post('/api/zero-touch/provision'))
            .send({ router_id: ROUTER_ID, credential: SECRET });
        expect(ok.status).toBe(200);
        expect(mockFindCredential).toHaveBeenCalledWith(ROUTER_ID, 'poll', SECRET);
        expect(db.execute).toHaveBeenCalledWith(
            'UPDATE mikrotiks SET last_poll_at = NOW() WHERE router_id = ?', [ROUTER_ID]
        );
    });

    test('heartbeat requires an independent router-scoped credential and uses only authenticated router identity', async () => {
        const response = await https(request(app).post('/api/zero-touch/heartbeat'))
            .send({ router_id: ROUTER_ID, credential: SECRET, setup_complete: '1' });
        expect(response.status).toBe(200);
        expect(mockFindCredential).toHaveBeenCalledWith(ROUTER_ID, 'heartbeat', SECRET);
        expect(mockGetWireguardStatus).not.toHaveBeenCalled();
    });

    test('a heartbeat updates liveness but cannot promote a router online without a fresh WireGuard handshake', async () => {
        db.execute.mockResolvedValueOnce([[{
            setup_status: 'configured', ssid: null, wireguard_ip: '10.7.0.9',
            wireguard_public_key: 'PUB', updated_at: null, last_heartbeat_at: null
        }]]).mockResolvedValueOnce([{ rowCount: 1 }]).mockResolvedValueOnce([[
            { setup_status: 'configured', ssid: null, wireguard_ip: '10.7.0.9', updated_at: null }
        ]]);

        const response = await https(request(app).post('/api/zero-touch/heartbeat'))
            .send({ router_id: ROUTER_ID, credential: SECRET });

        expect(response.status).toBe(200);
        const heartbeatUpdate = db.execute.mock.calls[1][0];
        expect(heartbeatUpdate).toMatch(/SET last_seen = NOW\(\), last_heartbeat_at = NOW\(\)/);
        expect(heartbeatUpdate).not.toMatch(/status\s*=|setup_status\s*=/i);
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
