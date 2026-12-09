jest.mock('../config/database', () => ({ execute: jest.fn() }));
jest.mock('../utils/encryption', () => ({ encrypt: value => `enc:${value}`, decrypt: value => String(value).replace(/^enc:/, '') }));

const db = require('../config/database');
const credentials = require('../services/routerCredentials');
const { hashToken } = require('../services/routerProvisioningSessions');

describe('per-router credential lifecycle', () => {
    beforeEach(() => jest.clearAllMocks());

    test('creates independent 256-bit scoped credentials and a 256-bit integrity key', () => {
        const one = credentials.createCredentialSet();
        const two = credentials.createCredentialSet();
        for (const field of ['heartbeatToken', 'pollToken', 'managementToken']) {
            expect(one[field]).toMatch(/^[A-Za-z0-9_-]{43}$/);
            expect(two[field]).not.toBe(one[field]);
        }
        expect(one.configMacKey).toMatch(/^[0-9a-f]{64}$/);
        expect(two.configMacKey).not.toBe(one.configMacKey);
        expect(hashToken(one.pollToken)).not.toBe(one.pollToken);
    });

    test('authenticates only the matching router and scope', async () => {
        const set = credentials.createCredentialSet();
        db.execute.mockResolvedValueOnce([[
            {
                router_id: 'HB-1', heartbeat_token_hash: hashToken(set.heartbeatToken),
                poll_token_hash: hashToken(set.pollToken), management_token_hash: hashToken(set.managementToken),
                config_mac_key_encrypted: `enc:${set.configMacKey}`, setup_status: 'pending', status: 'offline',
                revoked_at: null, generation: 1
            }
        ], []]);
        await expect(credentials.findRouterCredential('HB-1', 'poll', set.pollToken)).resolves.toMatchObject({ routerId: 'HB-1', scope: 'poll' });
        db.execute.mockResolvedValueOnce([[
            {
                router_id: 'HB-1', heartbeat_token_hash: hashToken(set.heartbeatToken),
                poll_token_hash: hashToken(set.pollToken), management_token_hash: hashToken(set.managementToken),
                config_mac_key_encrypted: `enc:${set.configMacKey}`, setup_status: 'pending', status: 'offline',
                revoked_at: null, generation: 1
            }
        ], []]);
        await expect(credentials.findRouterCredential('HB-1', 'heartbeat', set.pollToken)).resolves.toBeNull();
    });

    test('pending authentication does not promote; explicit verification and activation retire old credentials', async () => {
        const set = credentials.createCredentialSet();
        db.execute.mockResolvedValueOnce([[
            {
                router_id: 'HB-1', heartbeat_token_hash: '0'.repeat(64), poll_token_hash: '1'.repeat(64),
                management_token_hash: '2'.repeat(64), pending_heartbeat_token_hash: hashToken(set.heartbeatToken),
                pending_poll_token_hash: hashToken(set.pollToken), pending_management_token_hash: hashToken(set.managementToken),
                pending_config_mac_key_encrypted: `enc:${set.configMacKey}`,
                pending_expires_at: new Date(Date.now() + 60_000), revoked_at: null, generation: 1
            }
        ], []]);
        const staged = await credentials.findRouterCredential('HB-1', 'poll', set.pollToken);
        expect(staged).toMatchObject({ generation: 1, routerId: 'HB-1', credentialKind: 'pending' });
        expect(db.execute).toHaveBeenCalledTimes(1);

        db.execute.mockResolvedValueOnce([[{ router_id: 'HB-1' }], []]);
        await expect(credentials.verifyPendingRotation('HB-1', hashToken(set.pollToken))).resolves.toBe(true);
        expect(db.execute.mock.calls[1][0]).toMatch(/pending_verified_at = NOW\(\)/);

        db.execute.mockResolvedValueOnce([[{ router_id: 'HB-1' }], []]);
        await expect(credentials.activatePendingRotation('HB-1', hashToken(set.pollToken))).resolves.toEqual({ success: true, idempotent: false });
        const activation = db.execute.mock.calls[2][0];
        expect(activation).toMatch(/pending_verified_at IS NOT NULL/);
        expect(activation).toMatch(/generation = generation \+ 1/);
        expect(activation).toMatch(/pending_expires_at = NULL/);
        expect(activation).toMatch(/pending_expires_at > NOW\(\)/);
        expect(activation).toMatch(/revoked_at IS NULL/);
    });

    test('repeated rotation staging reuses the existing unexpired staged credential set and router identity', async () => {
        const pending = credentials.createCredentialSet();
        const connection = {
            beginTransaction: jest.fn().mockResolvedValue(undefined),
            execute: jest.fn().mockResolvedValueOnce([[
                {
                    router_id: 'HB-1', serial_number: 'SERIAL-1', setup_status: 'configured', wireguard_ip: '10.77.0.3', router_name: 'Site',
                    pending_heartbeat_token_encrypted: `enc:${pending.heartbeatToken}`,
                    pending_poll_token_encrypted: `enc:${pending.pollToken}`,
                    pending_management_token_encrypted: `enc:${pending.managementToken}`,
                    pending_config_mac_key_encrypted: `enc:${pending.configMacKey}`,
                    pending_expires_at: new Date(Date.now() + 300_000), revoked_at: null
                }
            ], []]),
            commit: jest.fn().mockResolvedValue(undefined),
            rollback: jest.fn().mockResolvedValue(undefined),
            release: jest.fn()
        };
        db.getConnection = jest.fn().mockResolvedValue(connection);
        const result = await credentials.createPendingRotation('HB-1');
        expect(result.credentialSet).toEqual(pending);
        expect(result.router).toMatchObject({ router_id: 'HB-1', serial_number: 'SERIAL-1' });
        expect(connection.execute.mock.calls[0][0]).toMatch(/FOR UPDATE OF c/);
        expect(connection.execute).toHaveBeenCalledTimes(1);
        expect(connection.commit).toHaveBeenCalledTimes(1);
        expect(connection.rollback).not.toHaveBeenCalled();
        expect(connection.release).toHaveBeenCalledTimes(1);
    });

    test('activation database errors propagate without reporting success', async () => {
        db.execute.mockRejectedValueOnce(new Error('database unavailable'));
        await expect(credentials.activatePendingRotation('HB-1', hashToken('p'.repeat(43))))
            .rejects.toThrow('database unavailable');
    });

    test('activation retry with already-promoted poll token is idempotent', async () => {
        const set = credentials.createCredentialSet();
        db.execute.mockResolvedValueOnce([[], []]).mockResolvedValueOnce([[{ router_id: 'HB-1' }], []]);
        await expect(credentials.activatePendingRotation('HB-1', hashToken(set.pollToken))).resolves.toEqual({ success: true, idempotent: true });
        expect(db.execute.mock.calls[0][0]).toMatch(/pending_verified_at IS NOT NULL/);
        expect(db.execute.mock.calls[1][0]).toMatch(/poll_token_hash = \?/);
    });
});
