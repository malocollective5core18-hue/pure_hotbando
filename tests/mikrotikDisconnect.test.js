jest.mock('../config/database', () => ({ execute: jest.fn().mockResolvedValue([[]]) }));
const mikrotikService = require('../utils/mikrotik');

describe('MikroTik disconnect verification', () => {
    let connectionSpy;
    let logSpy;

    afterEach(() => {
        if (connectionSpy) connectionSpy.mockRestore();
        if (logSpy) logSpy.mockRestore();
        connectionSpy = null;
        logSpy = null;
    });

    test('successful empty active print is verified idempotent success', async () => {
        const write = jest.fn().mockResolvedValue([]);
        connectionSpy = jest.spyOn(mikrotikService, 'getRouterConnection').mockResolvedValue({ write });
        await expect(mikrotikService._removeUserFromRouterImpl('AA:BB:CC:DD:EE:FF', 'router-1', '10.0.0.20')).resolves.toBe(true);
        expect(write).toHaveBeenCalledTimes(1);
    });

    test('removes only the current MAC and IP session and verifies it is gone', async () => {
        const write = jest.fn()
            .mockResolvedValueOnce([{ '.id': '*1', 'mac-address': 'AA:BB:CC:DD:EE:FF', address: '10.0.0.20' }])
            .mockResolvedValueOnce([])
            .mockResolvedValueOnce([]);
        connectionSpy = jest.spyOn(mikrotikService, 'getRouterConnection').mockResolvedValue({ write });
        await expect(mikrotikService._removeUserFromRouterImpl('AA:BB:CC:DD:EE:FF', 'router-1', '10.0.0.20')).resolves.toBe(true);
        expect(write.mock.calls[1]).toEqual(['/ip/hotspot/active/remove', ['=.id=*1']]);
        expect(write.mock.calls[2][0]).toBe('/ip/hotspot/active/print');
    });

    test('does not remove the same MAC active at a different client IP', async () => {
        const write = jest.fn().mockResolvedValueOnce([
            { '.id': '*1', 'mac-address': 'AA:BB:CC:DD:EE:FF', address: '10.0.0.21' }
        ]);
        connectionSpy = jest.spyOn(mikrotikService, 'getRouterConnection').mockResolvedValue({ write });
        await expect(mikrotikService._removeUserFromRouterImpl('AA:BB:CC:DD:EE:FF', 'router-1', '10.0.0.20')).resolves.toBe(true);
        expect(write).toHaveBeenCalledTimes(1);
    });

    test('returns false if session remains after removal', async () => {
        const session = { '.id': '*1', 'mac-address': 'AA:BB:CC:DD:EE:FF', address: '10.0.0.20' };
        const write = jest.fn().mockResolvedValueOnce([session]).mockResolvedValueOnce([]).mockResolvedValueOnce([session]);
        connectionSpy = jest.spyOn(mikrotikService, 'getRouterConnection').mockResolvedValue({ write });
        logSpy = jest.spyOn(console, 'error').mockImplementation(() => {});
        await expect(mikrotikService._removeUserFromRouterImpl('AA:BB:CC:DD:EE:FF', 'router-1', '10.0.0.20')).resolves.toBe(false);
    });

    test('returns false when a RouterOS print fails rather than treating it as absent', async () => {
        const write = jest.fn().mockRejectedValue(new Error('HB-MIKROTIK-WRITE-TIMEOUT'));
        connectionSpy = jest.spyOn(mikrotikService, 'getRouterConnection').mockResolvedValue({ write });
        logSpy = jest.spyOn(console, 'error').mockImplementation(() => {});
        await expect(mikrotikService._removeUserFromRouterImpl('AA:BB:CC:DD:EE:FF', 'router-1', '10.0.0.20')).resolves.toBe(false);
    });
});
