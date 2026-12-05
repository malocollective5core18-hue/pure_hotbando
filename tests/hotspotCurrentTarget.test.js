jest.mock('../config/database', () => ({ execute: jest.fn() }));
jest.mock('../utils/mikrotik', () => ({}));
jest.mock('../models/Campaign', () => ({}));
jest.mock('../utils/adPolicy', () => ({}));
jest.mock('../utils/pendingGrants', () => ({}));

const { getCurrentPortalTarget } = require('../controllers/hotspotController').helpers;

describe('current HotSpot router target', () => {
    const accountHistory = { mac_address: 'AA:AA:AA:AA:AA:AA', last_router_id: 'router-a' };

    test('uses verified current device identity when it differs from account history', () => {
        expect(getCurrentPortalTarget({
            ip: '10.0.0.20',
            session: {
                hotbando_user: accountHistory,
                mac: 'BB:BB:BB:BB:BB:BB', routerID: 'router-b',
                portalIdentityVerified: true, portalClientIP: '10.0.0.20'
            }
        })).toEqual({
            mac: 'BB:BB:BB:BB:BB:BB', routerID: 'router-b', clientIP: '10.0.0.20'
        });
    });

    test('historical account identity alone never creates a RouterOS target', () => {
        expect(getCurrentPortalTarget({
            ip: '10.0.0.20', session: { hotbando_user: accountHistory }
        })).toBeNull();
    });

    test('stale portal IP never creates a RouterOS target', () => {
        expect(getCurrentPortalTarget({
            ip: '10.0.0.20',
            session: {
                hotbando_user: accountHistory,
                mac: 'BB:BB:BB:BB:BB:BB', routerID: 'router-b',
                portalIdentityVerified: true, portalClientIP: '10.0.0.10'
            }
        })).toBeNull();
    });
});
