const express = require('express');
const request = require('supertest');

jest.mock('../config/database', () => ({ execute: jest.fn(async () => [[], []]) }));
jest.mock('../utils/logger', () => ({ info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() }));
const mockFindCredential = jest.fn();
const mockGetCredentialSet = jest.fn();
jest.mock('../services/routerCredentials', () => ({
    findRouterCredential: (...args) => mockFindCredential(...args),
    getRouterCredentialSet: (...args) => mockGetCredentialSet(...args)
}));
const mockProvisionRouter = jest.fn();
jest.mock('../utils/routerProvision', () => ({
    provisionRouter: (...args) => mockProvisionRouter(...args),
    registerRouter: jest.fn(),
    generateProvisioningPackage: (payload) => `# HOTBANDO-PROVISION-V1\n${payload}`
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
    mockFindCredential.mockResolvedValue({ routerId, scope: 'poll' });
    mockGetCredentialSet.mockResolvedValue({ configMacKey: 'c'.repeat(64) });
    mockProvisionRouter.mockResolvedValue({ router: { router_id: routerId }, script: '# approved config', pending: false });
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
        expect(query.status).toBe(400);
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
