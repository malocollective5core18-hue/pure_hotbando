jest.mock('../config/database', () => ({ execute: jest.fn() }));
jest.mock('../utils/logger', () => ({ info: jest.fn(), warn: jest.fn(), error: jest.fn() }));
jest.mock('../utils/packageEntitlement', () => ({
    extendUserPackage: jest.fn(async () => ({ usageUntil: new Date(Date.now() + 3600_000) }))
}));
jest.mock('../services/routerSplit', () => ({ recordRouterSplit: jest.fn() }));
jest.mock('../utils/pendingGrants', () => ({ createGiftGrant: jest.fn() }));

const { activatePackage } = require('../services/paymentFulfillment');

function executor() {
    return {
        execute: jest.fn(async sql => {
            if (sql === 'SELECT * FROM packages WHERE id = ?') return [[{ id: 4, name: '1 Hour', duration_hours: 1 }]];
            if (sql === 'SELECT * FROM users WHERE id = ?') return [[{
                id: 12, mac_address: 'AA:AA:AA:AA:AA:AA', last_router_id: 'router-a'
            }]];
            return [{ affectedRows: 1 }];
        })
    };
}

describe('payment activation RouterOS identity', () => {
    test('legacy account MAC/router fields do not become an auto-connect target', async () => {
        const db = executor();

        const result = await activatePackage(12, 4, 1000, {
            mac_address: 'AA:AA:AA:AA:AA:AA', router_id: 'router-a'
            // No portal_identity_verified marker: could be an old transaction.
        }, db);

        expect(result.connect).toBeNull();
    });

    test('a verified checkout targets its captured current device and router', async () => {
        const db = executor();

        const result = await activatePackage(12, 4, 1000, {
            mac_address: 'BB:BB:BB:BB:BB:BB', router_id: 'router-b',
            portal_identity_verified: true
        }, db);

        expect(result.connect).toMatchObject({
            mac: 'BB:BB:BB:BB:BB:BB', routerID: 'router-b'
        });
        expect(result.connect.mac).not.toBe('AA:AA:AA:AA:AA:AA');
    });
});
