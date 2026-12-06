jest.mock('../config/database', () => ({ execute: jest.fn(), getConnection: jest.fn() }));

const db = require('../config/database');
const sessions = require('../services/routerProvisioningSessions');

function connectionFor(state) {
    return {
        beginTransaction: jest.fn(async () => {}),
        commit: jest.fn(async () => {}),
        rollback: jest.fn(async () => {}),
        release: jest.fn(),
        execute: jest.fn(async (sql, values) => {
            if (/WITH consumed AS/i.test(sql)) {
                expect(sql).toMatch(/state = 'issued'/);
                expect(sql).toMatch(/revoked_at IS NULL/);
                expect(sql).toMatch(/expires_at > NOW\(\)/);
                if (state.consumed) return [[], []];
                state.consumed = true;
                return [[{
                    session_id: '123e4567-e89b-42d3-a456-426614174000',
                    owner_user_id: 7, target_router_id: null,
                    target_serial_normalized: 'SERIAL123'
                }], []];
            }
            return [{ affectedRows: 1 }, []];
        })
    };
}

describe('owner-issued provisioning session primitives', () => {
    test('generates 256-bit independent secrets and persists only their SHA-256 hash', async () => {
        const connection = connectionFor({ consumed: false });
        db.getConnection.mockResolvedValue(connection);
        const result = await sessions.createSession({ ownerId: 7, serialNumber: 'serial-123' });
        expect(result.secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
        expect(result.sessionId).toMatch(/^[0-9a-f-]{36}$/i);
        const insert = connection.execute.mock.calls.find(([sql]) => /INSERT INTO router_provisioning_sessions/.test(sql));
        expect(insert).toBeDefined();
        expect(insert[1][4]).toBe(sessions.hashToken(result.secret));
        expect(insert[1][4]).not.toBe(result.secret);
        expect(result.expiresAt.getTime() - result.createdAt.getTime()).toBeGreaterThanOrEqual(SESSION_TTL_MINIMUM);
    });

    test('only one of two concurrent consumers succeeds; replay is rejected', async () => {
        const state = { consumed: false };
        db.getConnection.mockImplementation(async () => connectionFor(state));
        const work = jest.fn(async () => ({ router: { router_id: 'HB-SERIAL123' } }));
        const request = { secret: 'x'.repeat(43), serialNumber: 'SERIAL123' };
        const results = await Promise.allSettled([
            sessions.withConsumedSession(request, work),
            sessions.withConsumedSession(request, work)
        ]);
        expect(results.filter(result => result.status === 'fulfilled')).toHaveLength(1);
        expect(results.filter(result => result.status === 'rejected')).toHaveLength(1);
        expect(work).toHaveBeenCalledTimes(1);
    });

    test('refuses blank identity and weak credential inputs before database access', async () => {
        await expect(sessions.withConsumedSession({ secret: 'short', serialNumber: 'SERIAL123' }, async () => ({})))
            .rejects.toThrow(/invalid, expired, revoked, or already used/);
        await expect(sessions.withConsumedSession({ secret: 'x'.repeat(43), serialNumber: ' ' }, async () => ({})))
            .rejects.toThrow(/serial number is required/);
        expect(db.getConnection).not.toHaveBeenCalled();
    });
});

const SESSION_TTL_MINIMUM = 14 * 60 * 1000;
