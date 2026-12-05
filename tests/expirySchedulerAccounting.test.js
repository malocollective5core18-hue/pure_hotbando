jest.mock('../config/database', () => ({ execute: jest.fn() }));
jest.mock('../utils/mikrotik', () => ({
    getRouterConnection: jest.fn(),
    removeUserFromRouter: jest.fn(),
}));
jest.mock('../utils/adPolicy', () => ({ purgeExpiredAds: jest.fn() }));
jest.mock('../services/withdrawalPayouts', () => ({ processWithdrawalPayouts: jest.fn() }));
jest.mock('../services/paymentReconciler', () => ({ reconcilePayments: jest.fn() }));

const db = require('../config/database');
const scheduler = require('../utils/expiryScheduler');

describe('expiry scheduler and RADIUS quota accounting', () => {
    beforeEach(() => {
        db.execute.mockReset().mockResolvedValue([[]]);
        scheduler.lastRadiusCleanupAt = 0;
    });

    test('does not deduct disconnect bytes a second time after FreeRADIUS accounting', async () => {
        await scheduler.tick();

        const balanceDebit = db.execute.mock.calls.find(([sql]) =>
            /UPDATE\s+users\s+SET\s+free_bytes\s*=\s*GREATEST\s*\(/i.test(sql)
        );
        expect(balanceDebit).toBeUndefined();
    });

    test('closes abandoned RADIUS rows and retains closed idempotency keys for 400 days', async () => {
        await scheduler.cleanupRadiusUsageSessions();

        expect(db.execute).toHaveBeenNthCalledWith(1, expect.stringContaining('INTERVAL 30 DAY'));
        expect(db.execute).toHaveBeenNthCalledWith(2, expect.stringContaining('INTERVAL 400 DAY'));
        expect(scheduler.lastRadiusCleanupAt).toBeGreaterThan(0);
    });

    test('does not scan the RADIUS ledger on every scheduler tick', async () => {
        scheduler.lastRadiusCleanupAt = Date.now();
        await scheduler.cleanupRadiusUsageSessions();
        expect(db.execute).not.toHaveBeenCalled();
    });
});
