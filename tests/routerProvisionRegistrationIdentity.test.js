const mockDbExecute = jest.fn();
jest.mock('../config/database', () => ({ execute: (...args) => mockDbExecute(...args) }));
jest.mock('../utils/logger', () => ({ info: jest.fn(), warn: jest.fn(), error: jest.fn() }));
jest.mock('../utils/encryption', () => ({ encrypt: value => `enc:${value}` }));
jest.mock('../utils/wireguard', () => ({
    generateKeyPair: jest.fn(() => ({ publicKey: 'router-public', privateKey: 'router-private' })),
    generatePresharedKey: jest.fn(() => 'preshared'),
    getNextAvailableIp: jest.fn(async () => '10.7.0.91'),
    saveRouterWireGuard: jest.fn(async () => {}),
    listenPort: 51820,
    networkCidr: '10.7.0.0/16',
    serverIp: '10.7.0.1'
}));
jest.mock('../services/routerProvisioningSessions', () => ({
    withConsumedSession: async (_input, work) => work({
        connection: { execute: (...args) => mockDbExecute(...args) },
        session: { target_router_id: null }
    }),
    hashToken: value => require('crypto').createHash('sha256').update(String(value)).digest('hex')
}));

const { registerRouter } = require('../utils/routerProvision');
const { routerIdFromSerial } = require('../utils/routerIdentity');

describe('zero-touch router registration identity', () => {
    beforeEach(() => jest.clearAllMocks());

    test('rejects random router IDs without a physical serial before database writes', async () => {
        await expect(registerRouter({ routerId: 'router-123-random' }))
            .rejects.toThrow('verified physical serial_number is required');
        expect(mockDbExecute).not.toHaveBeenCalled();
    });

    test('new records use the stable serial-derived ID even if a caller sends a random ID', async () => {
        const serial = 'AB:12 34';
        const stableId = routerIdFromSerial(serial);
        let insertedRow = null;
        mockDbExecute.mockImplementation(async (sql, params = []) => {
            if (/^SELECT \* FROM mikrotiks WHERE router_id =/.test(sql) && /LIMIT 2/.test(sql)) return [[]];
            if (/^SELECT \* FROM mikrotiks WHERE serial_number =/.test(sql)) return [[]];
            if (/^SELECT \* FROM mikrotiks WHERE UPPER\(REGEXP_REPLACE/.test(sql)) return [[]];
            if (/^INSERT INTO mikrotiks/.test(sql)) {
                insertedRow = {
                    id: 9, router_id: params[0], router_name: params[1], serial_number: params[4],
                    wireguard_public_key: null, wireguard_private_key: null, wireguard_ip: null
                };
                return [{ insertId: 9 }];
            }
            if (/^SELECT \* FROM mikrotiks WHERE id =/.test(sql)) return [[insertedRow]];
            if (/^UPDATE mikrotiks SET status = 'offline'/.test(sql)) return [{ affectedRows: 1 }];
            if (/^SELECT \* FROM mikrotiks WHERE router_id =/.test(sql)) return [[insertedRow]];
            return [[], []];
        });

        const result = await registerRouter({
            routerId: 'router-123-random', serial, identity: 'Branch Router',
            provisioningSecret: 'one-time-owner-secret-' + 'x'.repeat(40)
        });

        expect(result.pending).toBe(true);
        expect(result.router.router_id).toBe(stableId);
        const insert = mockDbExecute.mock.calls.find(([sql]) => /^INSERT INTO mikrotiks/.test(sql));
        expect(insert[1][0]).toBe(stableId);
        expect(insert[1][0]).not.toBe('router-123-random');
    });
});
