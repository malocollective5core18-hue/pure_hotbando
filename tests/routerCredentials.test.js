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

    test('promotion is one atomic update, expires pending values and increments generation', async () => {
        const set = credentials.createCredentialSet();
        db.execute.mockResolvedValueOnce([[
            {
                router_id: 'HB-1', heartbeat_token_hash: '0'.repeat(64), poll_token_hash: '1'.repeat(64),
                management_token_hash: '2'.repeat(64), pending_heartbeat_token_hash: hashToken(set.heartbeatToken),
                pending_poll_token_hash: hashToken(set.pollToken), pending_management_token_hash: hashToken(set.managementToken),
                pending_expires_at: new Date(Date.now() + 60_000), revoked_at: null
            }
        ], []]);
        db.execute.mockResolvedValueOnce([[
            {
                router_id: 'HB-1', setup_status: 'configuring', status: 'offline',
                config_mac_key_encrypted: `enc:${set.configMacKey}`, generation: 2
            }
        ], []]);
        const result = await credentials.findRouterCredential('HB-1', 'poll', set.pollToken);
        expect(result).toMatchObject({ generation: 2, routerId: 'HB-1' });
        const update = db.execute.mock.calls[1][0];
        expect(update).toMatch(/WITH promoted AS/);
        expect(update).toMatch(/pending_expires_at > NOW\(\)/);
        expect(update).toMatch(/generation = generation \+ 1/);
    });
});
