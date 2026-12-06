const mikrotikService = require('../utils/mikrotik');
const RouterOSOperationError = mikrotikService.RouterOSOperationError;
const { EventEmitter, once } = require('events');
const { Channel } = require('node-routeros/dist/Channel');

describe('bounded RouterOS writes', () => {
    const originalTimeout = mikrotikService.writeTimeoutMs;
    const originalOperationTimeout = mikrotikService.operationTimeoutMs;
    beforeEach(() => {
        mikrotikService.writeTimeoutMs = 15;
        mikrotikService.operationTimeoutMs = 15;
    });
    afterAll(() => {
        mikrotikService.writeTimeoutMs = originalTimeout;
        mikrotikService.operationTimeoutMs = originalOperationTimeout;
    });

    function patched(write) {
        const conn = { write: jest.fn(write) };
        return mikrotikService._patchConnectionWrites(conn);
    }

    test('preserves a successful non-empty print response', async () => {
        const rows = [{ name: 'customer' }];
        const conn = patched(() => Promise.resolve(rows));
        await expect(conn.write('/ip/hotspot/active/print')).resolves.toBe(rows);
    });

    test('preserves a successful empty print response including RouterOS !empty normalization', async () => {
        const conn = patched(() => Promise.resolve([]));
        await expect(conn.write('/ip/hotspot/active/print')).resolves.toEqual([]);
    });

    test('node-routeros !empty reply settles as a valid empty result', async () => {
        const channel = new EventEmitter();
        channel.trapped = false;
        channel.data = [];
        const done = once(channel, 'done');
        Channel.prototype.processPacket.call(channel, ['!empty']);
        await expect(done).resolves.toEqual([[]]);
    });

    test('converts a connection/write rejection into a typed failure', async () => {
        const conn = patched(() => Promise.reject(new Error('socket closed')));
        await expect(conn.write('/ip/hotspot/active/print')).rejects.toMatchObject({
            name: 'RouterOSOperationError', code: 'HB-MIKROTIK-WRITE-FAILED'
        });
    });

    test('print timeout rejects as typed timeout, never as an empty result', async () => {
        const conn = patched(() => new Promise(() => {}));
        await expect(conn.write('/ip/hotspot/active/print')).rejects.toMatchObject({
            code: 'HB-MIKROTIK-WRITE-TIMEOUT', command: '/ip/hotspot/active/print'
        });
    });

    test('timed-out cached connection is removed and closed before reuse', async () => {
        const conn = patched(() => new Promise(() => {}));
        const close = jest.fn();
        conn.close = close;
        mikrotikService.connections.set('router-timeout-test', conn);

        await expect(conn.write('/ip/hotspot/active/print')).rejects.toMatchObject({
            code: 'HB-MIKROTIK-WRITE-TIMEOUT'
        });

        expect(mikrotikService.connections.has('router-timeout-test')).toBe(false);
        expect(close).toHaveBeenCalledTimes(1);
    });

    test('rejects a malformed print response with a typed error', async () => {
        const conn = patched(() => Promise.resolve({ rows: [] }));
        await expect(conn.write('/ip/hotspot/active/print')).rejects.toMatchObject({
            code: 'HB-MIKROTIK-MALFORMED-RESPONSE'
        });
    });

    test('late result after timeout cannot change the timed out result or create a rejection', async () => {
        let resolveWrite;
        const conn = patched(() => new Promise(resolve => { resolveWrite = resolve; }));
        const result = conn.write('/ip/hotspot/active/print');
        await expect(result).rejects.toMatchObject({ code: 'HB-MIKROTIK-WRITE-TIMEOUT' });
        resolveWrite([]);
        await new Promise(resolve => setTimeout(resolve, 5));
        expect(resolveWrite).toBeDefined();
    });

    test('concurrent commands keep independent deadlines and responses', async () => {
        jest.useFakeTimers();
        try {
            const conn = patched(command => new Promise(resolve => {
            const delay = command === '/slow/print' ? 35 : 2;
            setTimeout(() => resolve([{ command }]), delay);
            }));
            const fast = conn.write('/fast/print');
            const slow = conn.write('/slow/print');
            const fastResult = expect(fast).resolves.toEqual([{ command: '/fast/print' }]);
            const slowResult = expect(slow).rejects.toMatchObject({ code: 'HB-MIKROTIK-WRITE-TIMEOUT' });
            await jest.advanceTimersByTimeAsync(2);
            await fastResult;
            await jest.advanceTimersByTimeAsync(13);
            await slowResult;
        } finally {
            jest.useRealTimers();
        }
    });

    test('mutation timeout rejects with the same typed contract', async () => {
        const conn = patched(() => new Promise(() => {}));
        await expect(conn.write('/ip/hotspot/active/remove', ['=.id=*1']))
            .rejects.toBeInstanceOf(RouterOSOperationError);
    });

    test('session and user print helpers propagate typed failures instead of returning empty lists', async () => {
        const getConnection = jest.spyOn(mikrotikService, 'getRouterConnection').mockResolvedValue({
            write: jest.fn().mockRejectedValue(new RouterOSOperationError(
                'HB-MIKROTIK-WRITE-TIMEOUT', '/ip/hotspot/active/print', 15
            ))
        });
        await expect(mikrotikService.getActiveSessions('router-1'))
            .rejects.toMatchObject({ code: 'HB-MIKROTIK-WRITE-TIMEOUT' });
        await expect(mikrotikService.getHotspotUsers('router-1'))
            .rejects.toMatchObject({ code: 'HB-MIKROTIK-WRITE-TIMEOUT' });
        getConnection.mockRestore();
    });

    test('operation-level timeout rejects with a typed result instead of false', async () => {
        await expect(mikrotikService._withOperationTimeout(new Promise(() => {}), 'test-operation'))
            .rejects.toMatchObject({ code: 'HB-MIKROTIK-OPERATION-TIMEOUT' });
    });

    test('repair downloads send bearer tokens in HTTPS POST data with certificate checks enabled', async () => {
        const calls = [];
        let fileReads = 0;
        const conn = { write: jest.fn(async (command, args) => {
            calls.push({ command, args });
            if (command === '/file/print') return fileReads++ === 0 ? [] : [{ size: '400' }];
            if (command === '/tool/fetch') return [{ status: 'finished' }];
            return [];
        }) };
        const connectionSpy = jest.spyOn(mikrotikService, 'getRouterConnection').mockResolvedValue(conn);
        const token = 'repair-secret-test-012345678901234567890';
        await expect(mikrotikService.fetchAndImportScript(
            'HB-1', 'https://example.test/api/zero-touch/repair-script', 'repair.rsc', null, `token=${token}`
        )).resolves.toBe(true);
        const fetch = calls.find(call => call.command === '/tool/fetch');
        expect(fetch.args).toContain('=http-method=post');
        expect(fetch.args).toContain(`=http-data=token=${token}`);
        expect(fetch.args).toContain('=check-certificate=yes');
        expect(fetch.args.find(value => value.startsWith('=url='))).toBe('=url=https://example.test/api/zero-touch/repair-script');
        connectionSpy.mockRestore();
    });
});
