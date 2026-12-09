const express = require('express');
const request = require('supertest');
const crypto = require('crypto');

jest.mock('../config/database', () => ({ execute: jest.fn(async () => [[], []]) }));
const db = require('../config/database');
jest.mock('../utils/logger', () => ({ info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() }));
const logger = require('../utils/logger');
const mockFindCredential = jest.fn();
const mockGetCredentialSet = jest.fn();
const mockGetPendingRotationSet = jest.fn();
const mockVerifyPendingRotation = jest.fn();
const mockActivatePendingRotation = jest.fn();
jest.mock('../services/routerCredentials', () => ({
    findRouterCredential: (...args) => mockFindCredential(...args),
    getRouterCredentialSet: (...args) => mockGetCredentialSet(...args),
    getPendingRotationSet: (...args) => mockGetPendingRotationSet(...args),
    verifyPendingRotation: (...args) => mockVerifyPendingRotation(...args),
    activatePendingRotation: (...args) => mockActivatePendingRotation(...args)
}));
const mockProvisionRouter = jest.fn();
const mockConnectRouter = jest.fn();
jest.mock('../utils/routerProvision', () => ({
    ...jest.requireActual('../utils/routerProvision'),
    provisionRouter: (...args) => mockProvisionRouter(...args),
    connectRouter: (...args) => mockConnectRouter(...args),
}));

const zeroTouchRouter = require('../routes/zeroTouch');
const app = express();
app.set('trust proxy', 1);
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use('/api/zero-touch', zeroTouchRouter);

const routerId = 'HB-ROUTER-123';
const token = 'p'.repeat(43);
const https = (call) => call.set('x-forwarded-proto', 'https');

beforeEach(() => {
    jest.clearAllMocks();
    mockFindCredential.mockResolvedValue({ routerId, scope: 'poll', credentialKind: 'current' });
    mockGetCredentialSet.mockResolvedValue({ configMacKey: 'c'.repeat(64) });
    mockGetPendingRotationSet.mockResolvedValue(null);
    mockVerifyPendingRotation.mockResolvedValue(true);
    mockActivatePendingRotation.mockResolvedValue({ success: true, idempotent: false });
    mockProvisionRouter.mockResolvedValue({ router: { router_id: routerId }, script: '# approved config', pending: false });
    mockConnectRouter.mockResolvedValue({ status: 'configuring' });
});

describe('router-scoped configuration polling', () => {
    test('does not accept the legacy GET route with query credentials', async () => {
        const response = await request(app).get(`/api/zero-touch/provision/${routerId}?secret=${token}`);
        expect(response.status).toBe(405);
        expect(response.headers.allow).toBe('POST');
    });

    test('rejects query credentials and validates the poll-scoped body token', async () => {
        const query = await https(request(app).post(`/api/zero-touch/provision?credential=${token}`))
            .send({ router_id: routerId });
        expect(query.status).toBe(200);
        expect(query.text).toContain('# HOTBANDO-ERROR-V1');
        const response = await https(request(app).post('/api/zero-touch/provision'))
            .send({ router_id: routerId, credential: token });
        expect(response.status).toBe(200);
        expect(response.headers['x-hotbando-status']).toBe('configuring');
        expect(response.text).toContain('# HOTBANDO-PROVISION-V1');
        expect(mockFindCredential).toHaveBeenCalledWith(routerId, 'poll', token);
    });

    test('returns no configuration package while owner approval is pending', async () => {
        mockProvisionRouter.mockResolvedValueOnce({ pending: true, script: '# pending approval' });
        const response = await https(request(app).post('/api/zero-touch/provision'))
            .send({ router_id: routerId, credential: token });
        expect(response.status).toBe(200);
        expect(response.headers['x-hotbando-status']).toBe('pending');
        expect(response.text).not.toContain('# HOTBANDO-PROVISION-V1');
        expect(response.text).toContain('# HOTBANDO-PENDING-V1');
        expect(response.headers['x-hotbando-outcome']).toBe('pending');
    });

    test('authentication rejection is an explicit error marker and never logs the poll token', async () => {
        mockFindCredential.mockResolvedValueOnce(null);
        const response = await https(request(app).post('/api/zero-touch/provision'))
            .send({ router_id: routerId, credential: token });
        expect(response.status).toBe(200);
        expect(response.headers['x-hotbando-outcome']).toBe('error');
        expect(response.text).toContain('# HOTBANDO-ERROR-V1');
        expect(response.text).toContain('error_code=HB_ROUTER_AUTH_REJECTED');
        expect(response.headers['x-hotbando-error-id']).toMatch(/^HB-ERR-/);
        expect(JSON.stringify(logger.info.mock.calls)).not.toContain(token);
    });

    test('status readiness is explicit and package state changes are handled without attempting an import', async () => {
        db.execute.mockResolvedValueOnce([[{ setup_status: 'configuring' }], []])
            .mockResolvedValueOnce([[], []]);
        const status = await https(request(app).post('/api/zero-touch/provision/status'))
            .send({ router_id: routerId, credential: token });
        expect(status.status).toBe(200);
        expect(status.headers['x-hotbando-outcome']).toBe('provision');
        expect(status.text).toContain('# HOTBANDO-PROVISION-READY-V1');

        mockProvisionRouter.mockResolvedValueOnce({ router: { router_id: routerId }, pending: true, status: 'configured' });
        const transitioned = await https(request(app).post('/api/zero-touch/provision'))
            .send({ router_id: routerId, credential: token });
        expect(transitioned.status).toBe(200);
        expect(transitioned.headers['x-hotbando-outcome']).toBe('configured');
        expect(transitioned.text).toContain('# HOTBANDO-CONFIGURED-V1');
        expect(transitioned.text).not.toContain('# HOTBANDO-PROVISION-V1');

        db.execute.mockResolvedValueOnce([[{ setup_status: 'configured' }], []])
            .mockResolvedValueOnce([[], []]);
        const configured = await https(request(app).post('/api/zero-touch/provision/status'))
            .send({ router_id: routerId, credential: token });
        expect(configured.status).toBe(200);
        expect(configured.headers['x-hotbando-outcome']).toBe('configured');
        expect(configured.text).toContain('# HOTBANDO-CONFIGURED-V1');
    });

    test('pending status stays read-only; host provisioning is deferred to the package request', async () => {
        db.execute.mockResolvedValueOnce([[{ setup_status: 'pending' }], []])
            .mockResolvedValueOnce([[], []]);
        const response = await https(request(app).post('/api/zero-touch/provision/status'))
            .send({ router_id: routerId, credential: token });
        expect(response.status).toBe(200);
        expect(response.headers['x-hotbando-outcome']).toBe('pending');
        expect(response.text).toContain('# HOTBANDO-PENDING-V1');
        expect(mockConnectRouter).not.toHaveBeenCalled();
    });

    test('current authenticated poller receives a refresh-ready marker and refresh package without host provisioning', async () => {
        mockGetPendingRotationSet.mockResolvedValue({
            pollToken: 'n'.repeat(43), heartbeatToken: 'b'.repeat(43), managementToken: 'm'.repeat(43), configMacKey: 'c'.repeat(64)
        });
        db.execute.mockResolvedValueOnce([[], []]) // status last_poll_at
            .mockResolvedValueOnce([[{ router_id: routerId, router_name: 'Existing', wireguard_ip: '10.77.0.3' }], []]);
        const status = await https(request(app).post('/api/zero-touch/provision/status'))
            .send({ router_id: routerId, credential: token });
        expect(status.text).toContain('# HOTBANDO-PROVISION-READY-V1');
        expect(status.headers['x-hotbando-status']).toBe('credential_refresh');

        const delivered = await https(request(app).post('/api/zero-touch/provision'))
            .send({ router_id: routerId, credential: token });
        expect(delivered.status).toBe(200);
        expect(delivered.text).toContain('# HOTBANDO-PROVISION-V1');
        expect(delivered.text).toContain('HB_POLLER_REFRESH_V1');
        expect(delivered.text).toContain('/api/zero-touch/poller-refresh/verify');
        expect(delivered.text).toContain('/api/zero-touch/poller-refresh/activate');
        expect(mockProvisionRouter).not.toHaveBeenCalled();
        expect(JSON.stringify(logger.info.mock.calls)).not.toContain('n'.repeat(43));
    });

    test('staged credential requires explicit verification before activation and activation is idempotent', async () => {
        mockFindCredential.mockResolvedValue({ routerId, scope: 'poll', credentialKind: 'pending' });
        const verified = await https(request(app).post('/api/zero-touch/poller-refresh/verify'))
            .send({ router_id: routerId, credential: token });
        expect(verified.text).toContain('# HOTBANDO-REFRESH-VERIFIED-V1');
        expect(mockVerifyPendingRotation).toHaveBeenCalledWith(routerId, expect.any(String));

        mockActivatePendingRotation.mockResolvedValueOnce({ success: true, idempotent: false });
        const activated = await https(request(app).post('/api/zero-touch/poller-refresh/activate'))
            .send({ router_id: routerId, credential: token });
        expect(activated.text).toContain('# HOTBANDO-REFRESH-ACTIVATED-V1');
        expect(mockActivatePendingRotation).toHaveBeenCalledWith(routerId, expect.any(String));

        mockFindCredential.mockResolvedValueOnce({ routerId, scope: 'poll', credentialKind: 'current' });
        mockActivatePendingRotation.mockResolvedValueOnce({ success: true, idempotent: true });
        const retry = await https(request(app).post('/api/zero-touch/poller-refresh/activate'))
            .send({ router_id: routerId, credential: token });
        expect(retry.text).toContain('# HOTBANDO-REFRESH-ACTIVATED-V1');
    });

    test('activation before staged verification is rejected and does not retire the old credential', async () => {
        mockFindCredential.mockResolvedValue({ routerId, scope: 'poll', credentialKind: 'pending' });
        mockActivatePendingRotation.mockResolvedValueOnce(false);
        const response = await https(request(app).post('/api/zero-touch/poller-refresh/activate'))
            .send({ router_id: routerId, credential: token });
        expect(response.status).toBe(200); // RouterOS protocol errors are markers over HTTP 200.
        expect(response.headers['x-hotbando-outcome']).toBe('error');
        expect(response.text).toContain('# HOTBANDO-ERROR-V1');
        expect(response.text).toContain('HB_POLLER_REFRESH_ACTIVATE_REJECTED');
        expect(response.text).not.toContain('# HOTBANDO-REFRESH-ACTIVATED-V1');
        expect(mockVerifyPendingRotation).not.toHaveBeenCalled();
    });

    test('activation success is correlated with request and router IDs without logging credentials', async () => {
        mockFindCredential.mockResolvedValue({ routerId, scope: 'poll', credentialKind: 'pending', generation: 7 });
        const response = await https(request(app).post('/api/zero-touch/poller-refresh/activate'))
            .send({ router_id: routerId, credential: token });
        expect(response.text).toContain('# HOTBANDO-REFRESH-ACTIVATED-V1');
        const activationLog = logger.info.mock.calls.find(([message]) => message === 'Router poller refresh activation accepted');
        expect(activationLog).toBeDefined();
        expect(activationLog[1]).toMatchObject({ routerID: routerId, credentialKind: 'pending', outcome: 'credentials_promoted', generation: 7 });
        expect(JSON.stringify(activationLog)).not.toContain(token);
    });

    test('pending refresh proof rejected unless explicit staged verification succeeds', async () => {
        mockFindCredential.mockResolvedValue({ routerId, scope: 'poll', credentialKind: 'pending' });
        mockVerifyPendingRotation.mockResolvedValueOnce(false);
        const response = await https(request(app).post('/api/zero-touch/poller-refresh/verify'))
            .send({ router_id: routerId, credential: token });
        expect(response.text).toContain('# HOTBANDO-ERROR-V1');
        expect(response.text).toContain('HB_POLLER_REFRESH_VERIFY_REJECTED');
    });

    test('staged poll credential cannot access ordinary provisioning before explicit activation', async () => {
        mockFindCredential.mockResolvedValue({ routerId, scope: 'poll', credentialKind: 'pending' });
        const response = await https(request(app).post('/api/zero-touch/provision'))
            .send({ router_id: routerId, credential: token });
        expect(response.text).toContain('# HOTBANDO-ERROR-V1');
        expect(response.text).toContain('HB_ROUTER_AUTH_REJECTED');
        expect(mockProvisionRouter).not.toHaveBeenCalled();
    });

    test('host failure during package delivery is a correlated ERROR response, not malformed script data', async () => {
        const hostFailure = new Error('host apply failed');
        hostFailure.code = 'WG_HOST_PROVISIONING_FAILED';
        hostFailure.errorId = 'HB-WG-test-host-id';
        hostFailure.requestId = 'host-request-test';
        mockProvisionRouter.mockRejectedValueOnce(hostFailure);

        const response = await https(request(app).post('/api/zero-touch/provision'))
            .send({ router_id: routerId, credential: token });
        expect(response.status).toBe(200);
        expect(response.headers['x-hotbando-outcome']).toBe('error');
        expect(response.headers['x-hotbando-error-code']).toBe('WG_HOST_PROVISIONING_FAILED');
        expect(response.text).toContain('# HOTBANDO-ERROR-V1');
        expect(response.text).toContain('request_id=host-request-test');
        expect(response.text).toContain('host_error_id=HB-WG-test-host-id');
        expect(response.text).not.toContain('host apply failed');
    });

    test('serves a newly generated no-store payload on every poll and exposes the source revision', async () => {
        const previousCommit = process.env.RENDER_GIT_COMMIT;
        process.env.RENDER_GIT_COMMIT = '3b9aef2566dabb559087fab971d6348d1bb5521b';
        mockProvisionRouter
            .mockResolvedValueOnce({ router: { router_id: routerId }, script: ':put "payload revision one"', pending: false })
            .mockResolvedValueOnce({ router: { router_id: routerId }, script: ':put "payload revision two"', pending: false });

        try {
            const first = await https(request(app).post('/api/zero-touch/provision'))
                .send({ router_id: routerId, credential: token });
            const second = await https(request(app).post('/api/zero-touch/provision'))
                .send({ router_id: routerId, credential: token });

            expect(first.status).toBe(200);
            expect(second.status).toBe(200);
            expect(first.headers['cache-control']).toContain('no-store');
            expect(second.headers['cache-control']).toContain('no-store');
            expect(first.headers['x-hotbando-outcome']).toBe('provision');
            expect(second.headers['x-hotbando-outcome']).toBe('provision');
            expect(first.headers['x-hotbando-source-commit']).toBe('3b9aef2566dabb559087fab971d6348d1bb5521b');
            expect(second.headers['x-hotbando-source-commit']).toBe('3b9aef2566dabb559087fab971d6348d1bb5521b');
            expect(first.headers['x-hotbando-package-id']).toMatch(/^[0-9a-f-]{36}$/i);
            expect(second.headers['x-hotbando-package-id']).toMatch(/^[0-9a-f-]{36}$/i);
            expect(first.headers['x-hotbando-package-id']).not.toBe(second.headers['x-hotbando-package-id']);
            expect(first.headers['x-hotbando-payload-sha256']).toBe(
                crypto.createHash('sha256').update(Buffer.from(first.text, 'utf8')).digest('hex')
            );
            expect(second.headers['x-hotbando-payload-sha256']).toBe(
                crypto.createHash('sha256').update(Buffer.from(second.text, 'utf8')).digest('hex')
            );
            expect(first.text).toContain('payload revision one');
            expect(first.text).not.toContain('payload revision two');
            expect(second.text).toContain('payload revision two');
            expect(second.text).not.toContain('payload revision one');
            expect(first.text).toContain(`# HOTBANDO-SOURCE-COMMIT: ${first.headers['x-hotbando-source-commit']}`);
            expect(second.text).toContain(`# HOTBANDO-PACKAGE-ID: ${second.headers['x-hotbando-package-id']}`);
            expect(first.text).toContain(`HB_CONFIG_TRACE source_commit=${first.headers['x-hotbando-source-commit']} package_id=${first.headers['x-hotbando-package-id']}`);
            const deliveries = logger.info.mock.calls.filter(([message]) => message === 'Provisioning script delivered to router');
            expect(deliveries).toHaveLength(2);
            expect(deliveries[0][1]).toMatchObject({ routerID: routerId, sourceCommit: first.headers['x-hotbando-source-commit'], packageId: first.headers['x-hotbando-package-id'] });
            expect(JSON.stringify(deliveries)).not.toContain(token);
            expect(mockProvisionRouter).toHaveBeenCalledTimes(2);
        } finally {
            if (previousCommit === undefined) delete process.env.RENDER_GIT_COMMIT;
            else process.env.RENDER_GIT_COMMIT = previousCommit;
        }
    });

    test('configured routers do not receive a repeated full configuration import', async () => {
        mockProvisionRouter.mockResolvedValueOnce({ pending: true, status: 'configured', script: '# already configured' });
        const response = await https(request(app).post('/api/zero-touch/provision'))
            .send({ router_id: routerId, credential: token });
        expect(response.status).toBe(200);
        expect(response.headers['x-hotbando-status']).toBe('configured');
        expect(response.text).not.toContain('approved config');
    });
});
