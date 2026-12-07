jest.mock('../config/database', () => ({ execute: jest.fn() }));
jest.mock('../utils/logger', () => ({ info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() }));
jest.mock('../utils/encryption', () => ({
    encrypt: value => value ? `cipher:${value}` : value,
    isEncrypted: value => typeof value === 'string' && value.startsWith('cipher:')
}));

const db = require('../config/database');
const wireguard = require('../utils/wireguard');

describe('WireGuard private key storage', () => {
    beforeEach(() => jest.clearAllMocks());

    test('new router private and preshared keys are encrypted before database write', async () => {
        db.execute.mockResolvedValueOnce([{ affectedRows: 1 }, []]);
        await wireguard.saveRouterWireGuard('HB-TEST', '10.77.0.8', 'PUBLIC-KEY', 'PRIVATE-KEY', 'PRESHARED-KEY');
        const [sql, values] = db.execute.mock.calls[0];
        expect(sql).toContain('wireguard_private_key = ?');
        expect(values).toEqual(['10.77.0.8', 'PUBLIC-KEY', 'cipher:PRIVATE-KEY', 'cipher:PRESHARED-KEY', 'HB-TEST']);
        expect(values).not.toContain('PRIVATE-KEY');
        expect(values).not.toContain('PRESHARED-KEY');
    });

    test('legacy plaintext key material is lazily encrypted with a compare-and-set update', async () => {
        db.execute.mockResolvedValueOnce([{ affectedRows: 1 }, []]);
        await wireguard.protectRouterKeyMaterial('HB-LEGACY', 'OLD-PRIVATE', 'OLD-PSK');
        expect(db.execute).toHaveBeenCalledTimes(1);
        const [sql, values] = db.execute.mock.calls[0];
        expect(sql).toContain('wireguard_private_key = ?');
        expect(sql).toContain('wireguard_private_key = ? AND COALESCE');
        expect(values.slice(0, 3)).toEqual(['cipher:OLD-PRIVATE', 'cipher:OLD-PSK', 'HB-LEGACY']);
    });

    test('already encrypted keys do not trigger a database rewrite', async () => {
        await wireguard.protectRouterKeyMaterial('HB-ENCRYPTED', 'cipher:PRIVATE', 'cipher:PSK');
        expect(db.execute).not.toHaveBeenCalled();
    });
});
