// Test-only key: exercise the production encrypted-at-rest path without
// relying on or exposing any deployment secret.
process.env.ENCRYPTION_KEY = 'a'.repeat(64);

const {
    ensureRouterWireGuard,
    provisionQuickSetup,
    verifyFreshPeerHandshake
} = require('../utils/quickSetupWireguard');

const config = {
    routerKeys: { privateKey: 'ROUTER-PRIVATE', publicKey: 'ROUTER-PUBLIC' },
    serverKeys: { publicKey: 'SERVER-PUBLIC' },
    assignedIp: '10.7.0.8', serverIp: '10.7.0.1',
    serverEndpoint: 'vpn.example.test', listenPort: 51820
};

function parseParams(params) {
    const values = {};
    for (const item of params) {
        const [key, ...parts] = item.slice(1).split('=');
        values[key] = parts.join('=');
    }
    return values;
}

function routerFake(initial = {}, options = {}) {
    const menus = {
        '/interface/wireguard': [], '/interface/wireguard/peers': [],
        '/ip/address': [], '/ip/route': [], '/ip/firewall/filter': [],
        ...initial
    };
    let nextId = 1;
    const writes = [];
    const conn = {
        menus, writes,
        async write(command, params = []) {
            writes.push({ command, params });
            if (command === options.failCommand) throw new Error(`injected ${command} failure`);
            const menu = command.replace(/\/(print|add|set|remove)$/, '');
            const action = command.slice(menu.length + 1);
            if (action === 'print') return menus[menu].map(row => ({ ...row }));
            if (action === 'add') {
                const row = { '.id': `*${nextId++}`, ...parseParams(params) };
                if (menu === '/interface/wireguard') row['public-key'] = 'ROUTER-PUBLIC';
                menus[menu].push(row);
                return [];
            }
            if (action === 'set') {
                const values = parseParams(params);
                const index = menus[menu].findIndex(row => row['.id'] === values['.id']);
                if (index < 0) throw new Error('resource id not found');
                Object.assign(menus[menu][index], values);
                if (menu === '/interface/wireguard') menus[menu][index]['public-key'] = 'ROUTER-PUBLIC';
                return [];
            }
            if (action === 'remove') {
                const values = parseParams(params);
                const index = menus[menu].findIndex(row => row['.id'] === values['.id']);
                if (index >= 0) menus[menu].splice(index, 1);
                return [];
            }
            throw new Error(`unexpected command ${command}`);
        }
    };
    return conn;
}

function dbFake({ saved = true, failFinal = false, failPersist = false } = {}) {
    const calls = [];
    const db = {
        calls,
        async execute(sql, values = []) {
            calls.push({ sql, values });
            if (/^\s*SELECT wireguard_ip/i.test(sql)) {
                return [saved ? [{ wireguard_ip: config.assignedIp, wireguard_public_key: config.routerKeys.publicKey, wireguard_private_key: config.routerKeys.privateKey, wireguard_preshared_key: '' }] : [{ wireguard_ip: null, wireguard_public_key: null, wireguard_private_key: null }]];
            }
            if (/wireguard_ip=\?/.test(sql)) return [{ affectedRows: failPersist ? 0 : 1 }];
            if (/setup_status='configured'/.test(sql)) return [{ affectedRows: failFinal ? 0 : 1 }];
            return [{ affectedRows: 1 }];
        }
    };
    return db;
}

function wireguardFake(overrides = {}) {
    return {
        serverIp: config.serverIp,
        serverPublicIp: config.serverEndpoint,
        listenPort: config.listenPort,
        addPeerToServer: jest.fn(async () => ({ success: true, applied: true })),
        applyServerConfig: jest.fn(async () => ({ success: true })),
        getServerStatus: jest.fn(async () => ({ running: true, peerHandshakes: { 'ROUTER-PUBLIC': Math.floor(Date.now() / 1000) } })),
        ...overrides
    };
}

describe('quick setup RouterOS ownership and retries', () => {
    test.each([
        ['operator-owned', [{ '.id': '*1', name: 'wg-hotbando', comment: 'operator-owned' }]],
        ['operator-owned with matching keys', [{ '.id': '*1', name: 'wg-hotbando', comment: 'operator-owned', 'listen-port': '13231', 'public-key': 'ROUTER-PUBLIC' }]],
        ['ownership missing', [{ '.id': '*1', name: 'wg-hotbando' }]]
    ])('preserves a same-name interface when %s', async (_label, rows) => {
        const conn = routerFake({ '/interface/wireguard': rows });
        await expect(ensureRouterWireGuard({ conn, ...config })).rejects.toThrow(/without verified HotBando ownership/);
        expect(conn.writes.some(write => write.command.endsWith('/remove'))).toBe(false);
        expect(conn.menus['/interface/wireguard']).toEqual(rows);
    });

    test('adopts an exact interface only when its persisted public key proves HotBando identity', async () => {
        const conn = routerFake({ '/interface/wireguard': [{
            '.id': '*1', name: 'wg-hotbando', 'listen-port': '13231', 'public-key': 'ROUTER-PUBLIC'
        }] });
        await ensureRouterWireGuard({ conn, ...config });
        expect(conn.menus['/interface/wireguard'][0].comment).toBe('HotBando:quick-wg:interface');
        expect(conn.writes.some(write => write.command.endsWith('/remove'))).toBe(false);
    });

    test('updates a verified managed interface in place when its settings drift', async () => {
        const conn = routerFake({ '/interface/wireguard': [{
            '.id': '*1', name: 'wg-hotbando', 'listen-port': '13232', 'public-key': 'OLD-PUBLIC',
            comment: 'HotBando:quick-wg:interface'
        }] });
        await ensureRouterWireGuard({ conn, ...config });
        expect(conn.menus['/interface/wireguard']).toHaveLength(1);
        expect(conn.menus['/interface/wireguard'][0]['.id']).toBe('*1');
        expect(conn.menus['/interface/wireguard'][0]['listen-port']).toBe('13231');
        expect(conn.writes.some(write => write.command.endsWith('/remove'))).toBe(false);
    });

    test('reuses managed resources on repeated provisioning without duplicates', async () => {
        const conn = routerFake();
        await ensureRouterWireGuard({ conn, ...config });
        const firstCounts = Object.fromEntries(Object.entries(conn.menus).map(([menu, rows]) => [menu, rows.length]));
        await ensureRouterWireGuard({ conn, ...config });
        expect(Object.fromEntries(Object.entries(conn.menus).map(([menu, rows]) => [menu, rows.length]))).toEqual(firstCounts);
        expect(conn.writes.some(write => write.command.endsWith('/remove'))).toBe(false);
    });

    test('propagates a required RouterOS write failure', async () => {
        const conn = routerFake({}, { failCommand: '/interface/wireguard/peers/add' });
        await expect(ensureRouterWireGuard({ conn, ...config })).rejects.toThrow(/injected/);
    });

    test.each([
        '/interface/wireguard/add', '/interface/wireguard/peers/add', '/ip/address/add',
        '/ip/route/add', '/ip/firewall/filter/add'
    ])('stops and propagates failures from required RouterOS operation %s', async command => {
        const conn = routerFake({}, { failCommand: command });
        await expect(ensureRouterWireGuard({ conn, ...config })).rejects.toThrow(/injected/);
        const failedAt = conn.writes.findIndex(write => write.command === command);
        expect(failedAt).toBeGreaterThanOrEqual(0);
        expect(conn.writes.slice(failedAt + 1).some(write => write.command.endsWith('/add'))).toBe(false);
    });
});

describe('quick setup completion integrity', () => {
    test('does not complete if server peer publication fails', async () => {
        const db = dbFake();
        const wireguardService = wireguardFake({ addPeerToServer: jest.fn(async () => ({ success: false, message: 'disk unavailable' })) });
        await expect(provisionQuickSetup({ conn: routerFake(), db, wireguardService, routerId: 'RT-1', ...config })).rejects.toThrow(/peer is not ready/);
        expect(db.calls.some(call => /setup_status='configured'/.test(call.sql))).toBe(false);
        expect(db.calls.some(call => /setup_status='failed'/.test(call.sql))).toBe(true);
    });

    test('does not modify RouterOS when WireGuard identity persistence fails', async () => {
        const db = dbFake({ saved: false, failPersist: true });
        const conn = routerFake();
        await expect(provisionQuickSetup({ conn, db, wireguardService: wireguardFake(), routerId: 'RT-1', ...config })).rejects.toThrow(/identity could not be saved/);
        expect(conn.writes.some(write => write.command.endsWith('/add') || write.command.endsWith('/set'))).toBe(false);
        expect(db.calls.some(call => /setup_status='failed'/.test(call.sql))).toBe(true);
    });

    test('does not complete if server apply reports failure', async () => {
        const db = dbFake();
        const wireguardService = wireguardFake({ applyServerConfig: jest.fn(async () => ({ success: false, message: 'watcher unavailable' })) });
        await expect(provisionQuickSetup({ conn: routerFake(), db, wireguardService, routerId: 'RT-1', ...config })).rejects.toThrow(/Server WireGuard apply failed/);
        expect(db.calls.some(call => /setup_status='configured'/.test(call.sql))).toBe(false);
        expect(db.calls.some(call => /setup_status='failed'/.test(call.sql))).toBe(true);
    });

    test('does not complete without a fresh server-observed handshake', async () => {
        const db = dbFake();
        const wireguardService = wireguardFake({ getServerStatus: jest.fn(async () => ({ running: true, peerHandshakes: {} })) });
        await expect(provisionQuickSetup({ conn: routerFake(), db, wireguardService, routerId: 'RT-1', ...config, handshakeTimeoutMs: 1, handshakeIntervalMs: 1 })).rejects.toThrow(/No fresh WireGuard handshake/);
        expect(db.calls.some(call => /setup_status='configured'/.test(call.sql))).toBe(false);
        expect(db.calls.some(call => /setup_status='failed'/.test(call.sql))).toBe(true);
    });

    test('does not complete if the final database update fails', async () => {
        const db = dbFake({ failFinal: true });
        await expect(provisionQuickSetup({ conn: routerFake(), db, wireguardService: wireguardFake(), routerId: 'RT-1', ...config })).rejects.toThrow(/Final setup state could not be saved/);
        expect(db.calls.some(call => /setup_status='failed'/.test(call.sql))).toBe(true);
    });

    test('completes only after required router, server, handshake, and database stages pass', async () => {
        const db = dbFake();
        const wireguardService = wireguardFake();
        const result = await provisionQuickSetup({ conn: routerFake(), db, wireguardService, routerId: 'RT-1', ...config });
        expect(result.success).toBe(true);
        expect(db.calls.at(-1).sql).toMatch(/setup_status='configured'/);
        expect(wireguardService.addPeerToServer).toHaveBeenCalledWith('RT-1', 'ROUTER-PUBLIC', '10.7.0.8');
    });

    test('rejects stale peer handshake timestamps', async () => {
        await expect(verifyFreshPeerHandshake({
            wireguardService: wireguardFake({ getServerStatus: jest.fn(async () => ({ running: true, peerHandshakes: { 'ROUTER-PUBLIC': 1 } })) }),
            publicKey: 'ROUTER-PUBLIC', timeoutMs: 0
        })).rejects.toThrow(/No fresh WireGuard handshake/);
    });
});
