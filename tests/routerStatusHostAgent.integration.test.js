'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const https = require('https');
const express = require('express');
const { execFileSync } = require('child_process');
const request = require('supertest');

const hmacSecret = 'c'.repeat(64);
const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hb-status-agent-state-'));
process.env.WG_HOST_AGENT_HMAC_SECRET = hmacSecret;
process.env.WG_AGENT_STATE_DIR = stateDir;
process.env.WG_NETWORK = '10.77.0.0/24';

jest.mock('../config/database', () => ({ execute: jest.fn() }));
jest.mock('../utils/encryption', () => ({
    isEncrypted: jest.fn(value => typeof value === 'string' && value.startsWith('enc:')),
    decrypt: jest.fn(value => String(value).slice(4))
}));

const db = require('../config/database');
const encryption = require('../utils/encryption');
const { createHandler, perform } = require('../scripts/hotbando-wg-agent');
const routerRoutes = require('../routes/routerRoutes');

describe('admin live RouterOS status over the authenticated host-agent HTTPS channel', () => {
    const routerId = 'HB-STATUS-END-TO-END';
    const wireguardIp = '10.77.0.9';
    const publicKey = Buffer.alloc(32, 31).toString('base64');
    const routerPassword = 'router-password-never-log-this';
    let tlsDir;
    let tlsCert;
    let server;
    let app;
    let restoreAgentCa;
    let apiConnections;
    let apiFailure;

    class FakeRouterOSAPI {
        constructor(options) { this.options = options; apiConnections += 1; }
        async connect() { if (apiFailure) throw Object.assign(new Error(apiFailure.message || 'test failure'), { code: apiFailure.code }); }
        async write(command) {
            if (command === '/system/identity/print') return [{ name: 'rb2011-live' }];
            if (command === '/system/resource/print') return [{ version: '7.19', uptime: '2d', 'cpu-load': '4', 'free-memory': '75MiB', 'total-memory': '128MiB', platform: 'MikroTik', 'board-name': 'RB2011UiAS-2HnD' }];
            if (command === '/ip/hotspot/active/print') return [{ user: 'customer-1' }];
            if (command === '/interface/print') return [{ name: 'ether1', disabled: 'false' }];
            throw new Error('Unexpected RouterOS read command');
        }
        close() {}
    }

    beforeAll(async () => {
        tlsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hb-status-agent-tls-'));
        const keyPath = path.join(tlsDir, 'key.pem');
        const certPath = path.join(tlsDir, 'cert.pem');
        execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-nodes', '-days', '1',
            '-keyout', keyPath, '-out', certPath, '-subj', '/CN=127.0.0.1',
            '-addext', 'subjectAltName=IP:127.0.0.1', '-addext', 'basicConstraints=critical,CA:TRUE'], { stdio: 'ignore' });
        tlsCert = fs.readFileSync(certPath);
        const previousCa = https.globalAgent.options.ca;
        https.globalAgent.options.ca = tlsCert;
        restoreAgentCa = () => { https.globalAgent.options.ca = previousCa; };

        const agentHandler = createHandler({
            execute: (operation, payload) => perform(operation, payload, {
                    RouterOSAPI: FakeRouterOSAPI,
                    readManagedDescriptors: () => [{ routerId, ip: wireguardIp, publicKey }],
                    liveAllowedIps: async () => new Map([[publicKey, [`${wireguardIp}/32`]]])
                })
        });
        server = https.createServer({ key: fs.readFileSync(keyPath), cert: tlsCert, minVersion: 'TLSv1.2' }, agentHandler);
        await new Promise((resolve, reject) => {
            server.once('error', reject);
            server.listen(0, '127.0.0.1', resolve);
        });
        process.env.WG_HOST_AGENT_URL = `https://127.0.0.1:${server.address().port}`;

        app = express();
        app.use((req, res, next) => {
            req.session = {};
            if (req.get('x-test-admin') === 'yes') req.session.admin_user = { id: 1, role: 'admin' };
            next();
        });
        app.use('/api/routers', routerRoutes);
    });

    beforeEach(() => {
        apiConnections = 0;
        apiFailure = null;
        encryption.isEncrypted.mockImplementation(value => typeof value === 'string' && value.startsWith('enc:'));
        encryption.decrypt.mockImplementation(value => String(value).slice(4));
        db.execute.mockReset().mockResolvedValue([[{
            router_id: routerId, routeros_username: 'hotbando-api', routeros_password: `enc:${routerPassword}`,
            port: 8728, wireguard_ip: wireguardIp, wireguard_public_key: publicKey
        }], []]);
    });

    afterAll(async () => {
        restoreAgentCa?.();
        if (server) await new Promise(resolve => server.close(resolve));
        if (tlsDir) fs.rmSync(tlsDir, { recursive: true, force: true });
        fs.rmSync(stateDir, { recursive: true, force: true });
        delete process.env.WG_AGENT_STATE_DIR;
        delete process.env.WG_HOST_AGENT_URL;
    });

    test('admin request crosses signed TLS RPC and returns actual RouterOS-shaped telemetry without secrets', async () => {
        const stderr = [];
        const stdout = [];
        const infoSpy = jest.spyOn(console, 'info').mockImplementation(() => {});
        const oldErr = process.stderr.write;
        const oldOut = process.stdout.write;
        process.stderr.write = chunk => { stderr.push(String(chunk)); return true; };
        process.stdout.write = chunk => { stdout.push(String(chunk)); return true; };
        try {
            const response = await request(app).get(`/api/routers/${routerId}/status`).set('x-test-admin', 'yes');
            expect(response.status).toBe(200);
            expect(response.body).toEqual({ success: true, status: expect.objectContaining({
                routerID: routerId, managementReachable: true, identity: 'rb2011-live', version: '7.19',
                boardName: 'RB2011UiAS-2HnD', activeUsers: 1, interfaces: 1,
                source: 'live-routeros-via-host-agent'
            }) });
            expect(apiConnections).toBe(1);
            expect(JSON.stringify(response.body)).not.toContain(routerPassword);
            expect(stdout.join('') + stderr.join('')).not.toContain(routerPassword);
            expect(stdout.join('') + stderr.join('')).not.toContain(hmacSecret);
            expect(infoSpy).toHaveBeenCalledWith('routeros_status_credential_lookup', expect.objectContaining({
                row_found: true,
                username_type: 'string', username_non_empty: true,
                password_type: 'string', password_non_empty: true, password_encrypted: true
            }));
            expect(infoSpy).toHaveBeenCalledWith('routeros_status_credential_decryption', expect.objectContaining({
                password_decryption_succeeded: true, decrypted_password_non_empty: true
            }));
            expect(JSON.stringify(infoSpy.mock.calls)).not.toContain(routerPassword);
            expect(JSON.stringify(infoSpy.mock.calls)).not.toContain(`enc:${routerPassword}`);
            expect(JSON.stringify(infoSpy.mock.calls)).not.toContain('hotbando-api');
            expect(db.execute).toHaveBeenCalledWith(expect.stringMatching(/SELECT router_id, user AS routeros_username, password AS routeros_password, port, wireguard_ip, wireguard_public_key FROM public\.mikrotiks WHERE router_id = \?/), [routerId]);
        } finally {
            infoSpy.mockRestore();
            process.stderr.write = oldErr;
            process.stdout.write = oldOut;
        }
    });

    test('admin authentication is required before reading router credentials or contacting the agent', async () => {
        const response = await request(app).get(`/api/routers/${routerId}/status`);
        expect(response.status).toBe(401);
        expect(db.execute).not.toHaveBeenCalled();
        expect(apiConnections).toBe(0);
    });

    test('logs only boolean/type metadata when the router row is missing', async () => {
        db.execute.mockResolvedValueOnce([[], []]);
        const infoSpy = jest.spyOn(console, 'info').mockImplementation(() => {});

        try {
            const response = await request(app).get(`/api/routers/${routerId}/status`).set('x-test-admin', 'yes');
            expect(response.status).toBe(404);
            expect(response.body.code).toBe('ROUTER_NOT_FOUND');
            expect(infoSpy).toHaveBeenCalledWith('routeros_status_credential_lookup', expect.objectContaining({
                row_found: false,
                username_type: 'undefined', username_non_empty: false,
                password_type: 'undefined', password_non_empty: false, password_encrypted: false
            }));
            expect(infoSpy.mock.calls.some(([event]) => event === 'routeros_status_credential_decryption')).toBe(false);
            expect(apiConnections).toBe(0);
        } finally { infoSpy.mockRestore(); }
    });

    test('explains missing RouterOS login fields without confusing HotBando poll tokens or contacting the agent', async () => {
        db.execute.mockResolvedValueOnce([[{
            router_id: routerId, routeros_username: 'admin', routeros_password: '',
            port: 8728, wireguard_ip: wireguardIp, wireguard_public_key: publicKey
        }], []]);

        const response = await request(app).get(`/api/routers/${routerId}/status`).set('x-test-admin', 'yes');

        expect(response.status).toBe(503);
        expect(response.body).toMatchObject({
            success: false,
            code: 'ROUTER_API_CREDENTIALS_MISSING',
            category: 'credentials_missing'
        });
        expect(response.body.status.error).toMatch(/RouterOS API username\/password are missing from this router record/);
        expect(response.body.status.error).toMatch(/router_credentials are HotBando polling tokens, not RouterOS login credentials/);
        expect(apiConnections).toBe(0);
    });

    test('logs decryption failure without logging ciphertext or calling the host agent', async () => {
        encryption.decrypt.mockImplementation(() => { throw new Error('synthetic decrypt failure'); });
        const infoSpy = jest.spyOn(console, 'info').mockImplementation(() => {});

        try {
            const response = await request(app).get(`/api/routers/${routerId}/status`).set('x-test-admin', 'yes');
            expect(response.status).toBe(503);
            expect(response.body.code).toBe('ROUTER_API_CREDENTIALS_UNAVAILABLE');
            expect(infoSpy).toHaveBeenCalledWith('routeros_status_credential_lookup', expect.objectContaining({
                row_found: true, username_type: 'string', username_non_empty: true,
                password_type: 'string', password_non_empty: true, password_encrypted: true
            }));
            expect(infoSpy).toHaveBeenCalledWith('routeros_status_credential_decryption', expect.objectContaining({
                password_decryption_succeeded: false, decrypted_password_non_empty: false
            }));
            expect(JSON.stringify(infoSpy.mock.calls)).not.toContain(routerPassword);
            expect(apiConnections).toBe(0);
        } finally { infoSpy.mockRestore(); }
    });

    test('returns a router timeout distinctly from a host-agent connection failure', async () => {
        apiFailure = { code: 'ETIMEDOUT' };
        const routerTimeout = await request(app).get(`/api/routers/${routerId}/status`).set('x-test-admin', 'yes');
        expect(routerTimeout.status).toBe(503);
        expect(routerTimeout.body).toMatchObject({ success: false, code: 'ROUTER_API_TIMEOUT', category: 'timeout' });
        expect(routerTimeout.body.status.error).toMatch(/timed out from the WireGuard host/);
        expect(routerTimeout.body.status.errorId).toMatch(/^HB-ROS-/);

        const configuredUrl = process.env.WG_HOST_AGENT_URL;
        process.env.WG_HOST_AGENT_URL = 'https://127.0.0.1:1';
        try {
            const agentUnavailable = await request(app).get(`/api/routers/${routerId}/status`).set('x-test-admin', 'yes');
            expect(agentUnavailable.status).toBe(503);
            expect(agentUnavailable.body).toMatchObject({ success: false,
                code: 'ROUTER_STATUS_AGENT_UNAVAILABLE', category: 'agent_unavailable' });
            expect(agentUnavailable.body.status.error).toMatch(/host agent; the router was not checked/);
        } finally { process.env.WG_HOST_AGENT_URL = configuredUrl; }
    });
});
