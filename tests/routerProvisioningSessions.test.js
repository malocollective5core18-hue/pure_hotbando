jest.mock('../config/database', () => ({ execute: jest.fn(), getConnection: jest.fn() }));
jest.mock('../utils/encryption', () => ({ encrypt: value => `enc:${value}`, decrypt: value => String(value).slice(4) }));

const db = require('../config/database');
const sessions = require('../services/routerProvisioningSessions');

beforeEach(() => {
    db.execute.mockReset();
    db.getConnection.mockReset();
});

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
                expect(sql).toMatch(/preparation_verified_at IS NOT NULL/);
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
        expect(result.preparationToken).toMatch(/^[A-Za-z0-9_-]{43}$/);
        expect(result.sessionId).toMatch(/^[0-9a-f-]{36}$/i);
        const insert = connection.execute.mock.calls.find(([sql]) => /INSERT INTO router_provisioning_sessions/.test(sql));
        expect(insert).toBeDefined();
        expect(insert[1][4]).toMatch(/^[0-9a-f]{64}$/);
        expect(insert[1][7]).toBe(sessions.hashToken(result.preparationToken));
        expect(insert[1][7]).not.toBe(result.preparationToken);
        expect(result.expiresAt.getTime() - result.createdAt.getTime()).toBeGreaterThanOrEqual(SESSION_TTL_MINIMUM);
    });

    test('preparation is verified against the stored target serial and minimum RouterOS version', async () => {
        db.execute.mockResolvedValueOnce([[{
            session_id: '123e4567-e89b-42d3-a456-426614174000',
            target_serial_normalized: 'SERIAL123', preparation_verified_at: new Date('2026-12-06T00:00:00Z')
        }]]);
        const result = await sessions.verifyPreparation({
            sessionId: '123e4567-e89b-42d3-a456-426614174000', preparationToken: 'p'.repeat(43),
            serialNumber: 'SERIAL123', identity: 'Shop', model: 'RB5009', firmwareVersion: '7.19.1', routerOsVersion: '7.19.1'
        });
        expect(result.serialNumber).toBe('SERIAL123');
        expect(db.execute.mock.calls[0][0]).toMatch(/^\s*WITH verified AS \(/i);
        expect(db.execute.mock.calls[0][0]).toContain('RETURNING session_id, target_serial_normalized, preparation_verified_at');
        expect(db.execute.mock.calls[0][0]).toContain("state = 'issued'");
        expect(db.execute.mock.calls[0][0]).toContain('expires_at > NOW()');
        expect(db.execute.mock.calls[0][0]).toContain('preparation_token_hash = ?');
        expect(db.execute.mock.calls[0][1][6]).toBe(sessions.hashToken('p'.repeat(43)));
    });

    test('rejects unsupported RouterOS versions and mismatched/expired sessions without recording preparation', async () => {
        await expect(sessions.verifyPreparation({
            sessionId: '123e4567-e89b-42d3-a456-426614174000', preparationToken: 'p'.repeat(43),
            serialNumber: 'SERIAL123', routerOsVersion: '7.18.2'
        })).rejects.toMatchObject({ code: 'HB_ROUTEROS_VERSION_UNSUPPORTED' });
        db.execute.mockResolvedValueOnce([[]]);
        db.execute.mockResolvedValueOnce([[{
            state: 'issued', revoked_at: null, expired: false, token_matches: true,
            target_serial_matches: false, prior_serial_matches: true
        }]]);
        await expect(sessions.verifyPreparation({
            sessionId: '123e4567-e89b-42d3-a456-426614174000', preparationToken: 'p'.repeat(43),
            serialNumber: 'WRONG-SERIAL', routerOsVersion: '7.19.1'
        })).rejects.toMatchObject({
            message: expect.stringMatching(/invalid, expired, revoked, or already used/),
            code: 'HB_PREPARATION_SERIAL_MISMATCH',
            diagnosticDetails: expect.objectContaining({ targetSerialMatches: false, tokenMatches: true })
        });
        expect(db.execute).toHaveBeenCalledTimes(2);
    });

    test.each([
        ['wrong token', { state: 'issued', revoked_at: null, expired: false, token_matches: false, target_serial_matches: true, prior_serial_matches: true }, 'HB_PREPARATION_TOKEN_MISMATCH'],
        ['wrong serial', { state: 'issued', revoked_at: null, expired: false, token_matches: true, target_serial_matches: false, prior_serial_matches: true }, 'HB_PREPARATION_SERIAL_MISMATCH'],
        ['revoked session', { state: 'issued', revoked_at: new Date(), expired: false, token_matches: true, target_serial_matches: true, prior_serial_matches: true }, 'HB_PREPARATION_SESSION_REVOKED'],
        ['expired session', { state: 'issued', revoked_at: null, expired: true, token_matches: true, target_serial_matches: true, prior_serial_matches: true }, 'HB_PREPARATION_SESSION_EXPIRED'],
        ['consumed session', { state: 'consumed', revoked_at: null, expired: false, token_matches: true, target_serial_matches: true, prior_serial_matches: true }, 'HB_PREPARATION_SESSION_NOT_ACTIVE'],
        ['changed serial after prior verification', { state: 'issued', revoked_at: null, expired: false, token_matches: true, target_serial_matches: true, prior_serial_matches: false }, 'HB_PREPARATION_SERIAL_CHANGED']
    ])('%s is rejected with a safe diagnostic classification', async (_label, diagnosticRow, code) => {
        db.execute.mockResolvedValueOnce([[]]).mockResolvedValueOnce([[diagnosticRow]]);
        await expect(sessions.verifyPreparation({
            sessionId: '123e4567-e89b-42d3-a456-426614174000', preparationToken: 'p'.repeat(43),
            serialNumber: 'SERIAL123', routerOsVersion: '7.19.1'
        })).rejects.toMatchObject({ code, diagnosticDetails: expect.any(Object) });
    });

    test('missing session and malformed token are rejected without claiming verification', async () => {
        db.execute.mockResolvedValueOnce([[]]).mockResolvedValueOnce([[]]);
        await expect(sessions.verifyPreparation({
            sessionId: '123e4567-e89b-42d3-a456-426614174000', preparationToken: 'p'.repeat(43),
            serialNumber: 'SERIAL123', routerOsVersion: '7.19.1'
        })).rejects.toMatchObject({ code: 'HB_PREPARATION_SESSION_NOT_FOUND' });
        await expect(sessions.verifyPreparation({
            sessionId: 'invalid', preparationToken: 'short', serialNumber: 'SERIAL123', routerOsVersion: '7.19.1'
        })).rejects.toThrow(/invalid, expired, revoked, or already used/);
    });

    test('already verified session with the same serial is idempotent', async () => {
        const verifiedAt = new Date('2026-12-06T00:00:00Z');
        db.execute.mockResolvedValueOnce([[{
            session_id: '123e4567-e89b-42d3-a456-426614174000',
            target_serial_normalized: 'SERIAL123', preparation_verified_at: verifiedAt
        }]]);
        const result = await sessions.verifyPreparation({
            sessionId: '123e4567-e89b-42d3-a456-426614174000', preparationToken: 'p'.repeat(43),
            serialNumber: 'SERIAL123', routerOsVersion: '7.19.1'
        });
        expect(result.verifiedAt).toEqual(verifiedAt);
        expect(db.execute).toHaveBeenCalledTimes(1);
    });

    test('concurrent preparation retries for the same serial both remain valid', async () => {
        const verifiedAt = new Date('2026-12-06T00:00:00Z');
        db.execute.mockImplementation(async () => [[{
            session_id: '123e4567-e89b-42d3-a456-426614174000',
            target_serial_normalized: 'SERIAL123', preparation_verified_at: verifiedAt
        }]]);
        const request = {
            sessionId: '123e4567-e89b-42d3-a456-426614174000', preparationToken: 'p'.repeat(43),
            serialNumber: 'SERIAL123', routerOsVersion: '7.19.1'
        };
        const results = await Promise.all([sessions.verifyPreparation(request), sessions.verifyPreparation(request)]);
        expect(results).toHaveLength(2);
        expect(results.every(result => result.serialNumber === 'SERIAL123')).toBe(true);
        expect(db.execute).toHaveBeenCalledTimes(2);
    });

    test('only one of two concurrent consumers succeeds; replay is rejected', async () => {
        const state = { consumed: false };
        db.getConnection.mockImplementation(async () => connectionFor(state));
        const work = jest.fn(async () => ({ router: { router_id: 'HB-SERIAL123', setup_status: 'pending' }, created: false }));
        const request = { secret: 'x'.repeat(43), serialNumber: 'SERIAL123', sessionId: '123e4567-e89b-42d3-a456-426614174000' };
        const results = await Promise.allSettled([
            sessions.withConsumedSession(request, work),
            sessions.withConsumedSession(request, work)
        ]);
        expect(results.filter(result => result.status === 'fulfilled')).toHaveLength(1);
        expect(results.filter(result => result.status === 'rejected')).toHaveLength(1);
        expect(work).toHaveBeenCalledTimes(1);
    });

    test('registration database failure rolls back session consumption so a safe retry can succeed', async () => {
        const state = { consumed: false };
        const connections = [];
        db.getConnection.mockImplementation(async () => {
            const connection = connectionFor(state);
            const rollback = connection.rollback;
            connection.rollback = jest.fn(async () => {
                state.consumed = false;
                await rollback();
            });
            connections.push(connection);
            return connection;
        });
        const request = {
            secret: 'x'.repeat(43), serialNumber: 'SERIAL123',
            sessionId: '123e4567-e89b-42d3-a456-426614174000'
        };
        const failOnce = jest.fn()
            .mockRejectedValueOnce(Object.assign(new Error('credential insert failed'), { code: '42703' }))
            .mockResolvedValue({ router: { router_id: 'HB-SERIAL123', setup_status: 'pending' }, created: true });

        await expect(sessions.withConsumedSession(request, failOnce)).rejects.toThrow('credential insert failed');
        expect(state.consumed).toBe(false);
        const retried = await sessions.withConsumedSession(request, failOnce);

        expect(retried.router.router_id).toBe('HB-SERIAL123');
        expect(failOnce).toHaveBeenCalledTimes(2);
        expect(connections[0].rollback).toHaveBeenCalledTimes(1);
        expect(connections[1].commit).toHaveBeenCalledTimes(1);
    });

    test('refuses blank identity and weak credential inputs before database access', async () => {
        await expect(sessions.withConsumedSession({ secret: 'short', serialNumber: 'SERIAL123', sessionId: '123e4567-e89b-42d3-a456-426614174000' }, async () => ({})))
            .rejects.toThrow(/invalid, expired, revoked, or already used/);
        await expect(sessions.withConsumedSession({ secret: 'x'.repeat(43), serialNumber: ' ', sessionId: '123e4567-e89b-42d3-a456-426614174000' }, async () => ({})))
            .rejects.toThrow(/serial number is required/);
        expect(db.getConnection).not.toHaveBeenCalled();
    });
});

const SESSION_TTL_MINIMUM = 14 * 60 * 1000;
