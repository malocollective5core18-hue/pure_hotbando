jest.mock('../config/database', () => ({ execute: jest.fn() }));
jest.mock('../utils/logger', () => ({ info: jest.fn(), warn: jest.fn(), error: jest.fn() }));

const VALID_PUBLIC_KEY = Buffer.alloc(32, 7).toString('base64');
const originalEnv = {
    key: process.env.WG_SERVER_PUBLIC_KEY,
    port: process.env.WG_PORT
};

function loadService(publicKey = VALID_PUBLIC_KEY) {
    jest.resetModules();
    process.env.WG_SERVER_PUBLIC_KEY = publicKey;
    process.env.WG_PORT = '443';
    jest.doMock('../config/database', () => ({ execute: jest.fn() }));
    jest.doMock('../utils/logger', () => ({ info: jest.fn(), warn: jest.fn(), error: jest.fn() }));
    return require('../utils/wireguard');
}

afterAll(() => {
    if (originalEnv.key === undefined) delete process.env.WG_SERVER_PUBLIC_KEY;
    else process.env.WG_SERVER_PUBLIC_KEY = originalEnv.key;
    if (originalEnv.port === undefined) delete process.env.WG_PORT;
    else process.env.WG_PORT = originalEnv.port;
});

describe('persistent WireGuard server identity checks', () => {
    test('uses the existing configured public identity and never returns a private key to the app', () => {
        const service = loadService();
        expect(service.ensureServerKeys()).toEqual({ publicKey: VALID_PUBLIC_KEY, privateKey: null });
    });

    test('rejects a missing identity instead of generating a replacement', () => {
        const service = loadService('');
        expect(() => service.ensureServerKeys()).toThrow(/persistent WireGuard host/);
    });

    test('rejects malformed public key values', () => {
        const service = loadService('not-a-wireguard-key');
        expect(() => service.ensureServerKeys()).toThrow(/32 bytes/);
    });

    test('rejects a stopped host or a mismatched live server identity', async () => {
        const service = loadService();
        service.getServerStatus = jest.fn(async () => ({
            running: true, statusAvailable: true, serverPublicKey: Buffer.alloc(32, 8).toString('base64'),
            listenPort: 443, updatedAt: Math.floor(Date.now() / 1000)
        }));
        await expect(service.assertServerReady()).rejects.toThrow(/does not match WG_SERVER_PUBLIC_KEY/);

        service.getServerStatus.mockResolvedValueOnce({ running: false, statusAvailable: true });
        await expect(service.assertServerReady()).rejects.toThrow(/not confirmed running/);
    });

    test('keeps the same identity when the application module restarts with persistent configuration', () => {
        const firstStart = loadService().ensureServerKeys().publicKey;
        const nextStart = loadService().ensureServerKeys().publicKey;
        expect(nextStart).toBe(firstStart);
    });
});
