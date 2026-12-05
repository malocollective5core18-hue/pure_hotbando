jest.mock('../config/database', () => ({ execute: jest.fn(async () => [[]]) }));
jest.mock('../utils/mikrotik', () => ({ getRouterConnection: jest.fn() }));
jest.mock('../utils/logger', () => ({ info: jest.fn(), warn: jest.fn(), error: jest.fn() }));
jest.mock('../utils/encryption', () => ({ encrypt: value => `enc:${value}` }));

const db = require('../config/database');
const mikrotikService = require('../utils/mikrotik');
const routerManager = require('../utils/routerManager');

function makeConnection(write) {
    return {
        write: jest.fn(async (command, params = []) => {
            if (write) {
                const override = await write(command, params);
                if (override !== undefined) return override;
            }
            if (command === '/ip/route/print') return Promise.resolve([{ 'dst-address': '0.0.0.0/0', gateway: '192.0.2.1', disabled: 'false', active: 'true' }]);
            if (command === '/ip/dns/print') return Promise.resolve([{ 'allow-remote-requests': 'true' }]);
            if (command === '/interface/print') return Promise.resolve([{ name: 'wlan1', type: 'wlan' }]);
            if (command === '/interface/wireless/print') return Promise.resolve([{ name: 'wlan1', '.id': '*wifi1', disabled: 'false' }]);
            if (command === '/ip/hotspot/print') return Promise.resolve([{ name: 'hotspot1', comment: 'HotBando manager', '.id': '*hs1', interface: 'wlan1', 'address-pool': 'hotbando-pool', profile: 'hotbando-hotspot-profile', disabled: 'false' }]);
            if (command === '/ip/hotspot/profile/print') return Promise.resolve([{ name: 'hotbando-hotspot-profile', '.id': '*1', comment: 'HotBando:hotspot-profile' }]);
            if (command === '/ip/hotspot/user/profile/print') return Promise.resolve([]);
            return Promise.resolve([]);
        })
    };
}

describe('router manager configuration evidence', () => {
    beforeEach(() => {
        jest.clearAllMocks();
        mikrotikService.getRouterConnection.mockResolvedValue(makeConnection());
    });

    test('partial RouterOS command failure is not reported as successful configuration', async () => {
        const conn = makeConnection((command, params = []) => {
            if (command === '/ip/firewall/nat/add' && params.includes('=action=masquerade')) {
                return Promise.reject(new Error('masquerade write failed'));
            }
            if (command === '/ip/hotspot/print') return [{ name: 'hotspot1', comment: 'HotBando manager', '.id': '*hs1', interface: 'wlan1', 'address-pool': 'hotbando-pool', profile: 'hotbando-hotspot-profile', disabled: 'false' }];
            if (command === '/ip/hotspot/profile/print') return [{ name: 'hotbando-hotspot-profile', '.id': '*1', comment: 'HotBando:hotspot-profile' }];
            if (command === '/ip/hotspot/user/profile/print') return [];
            return undefined;
        });
        mikrotikService.getRouterConnection.mockResolvedValue(conn);

        const result = await routerManager.configureRouter('router-1', {
            serverIP: '10.7.0.1', radiusSecret: 'test-secret'
        });

        expect(result.success).toBe(false);
        expect(result.failed.some(item => item.label === 'Ensure NAT masquerade')).toBe(true);
        const profileWrite = conn.write.mock.calls.find(([command]) => command === '/ip/hotspot/profile/set');
        expect(profileWrite[1]).toEqual(expect.arrayContaining([
            '=use-radius=yes', '=radius-accounting=yes', '=radius-interim-update=30s',
            '=login-by=http-pap,http-chap,mac'
        ]));
        expect(db.execute).toHaveBeenLastCalledWith(
            expect.stringContaining('setup_status = ?, setup_step = ?'),
            ['HotBando-Free-WiFi', 'failed', 3, 'router-1']
        );
    });

    test('successful writes remain configuring until independent verification succeeds', async () => {
        const result = await routerManager.configureRouter('router-1', {
            serverIP: '10.7.0.1', radiusSecret: 'test-secret'
        });

        expect(result.success).toBe(true);
        expect(db.execute).toHaveBeenLastCalledWith(
            expect.stringContaining('setup_status = ?, setup_step = ?'),
            ['HotBando-Free-WiFi', 'configuring', 5, 'router-1']
        );
    });

    test('inactive default route blocks setup before any configuration-changing command', async () => {
        const conn = makeConnection(command => {
            if (command === '/ip/route/print') return [{ 'dst-address': '0.0.0.0/0', gateway: '192.0.2.1', disabled: 'false', active: 'false' }];
            return undefined;
        });
        mikrotikService.getRouterConnection.mockResolvedValue(conn);

        const result = await routerManager.configureRouter('router-1', { serverIP: '10.7.0.1', radiusSecret: 'secret' });

        expect(result).toMatchObject({ success: false, checks: { wanRoute: { defaultRouteExists: true, activeDefaultRoute: false } } });
        expect(conn.write.mock.calls.every(([command]) => command.endsWith('/print'))).toBe(true);
        expect(db.execute).not.toHaveBeenCalled();
    });

    test('matching settings without a HotBando ownership marker are conflicts, never adopted by similarity', async () => {
        const conn = makeConnection(command => {
            if (command === '/ip/address/print') return [{ '.id': '*operator-address', address: '10.5.50.1/24', interface: 'wlan1', comment: 'operator WAN alias' }];
            return undefined;
        });
        mikrotikService.getRouterConnection.mockResolvedValue(conn);

        const result = await routerManager.configureRouter('router-1', { serverIP: '10.7.0.1', radiusSecret: 'secret' });

        expect(result.success).toBe(false);
        expect(result.failed.some(item => item.label === 'Ensure hotspot IP address')).toBe(true);
        expect(result.ownershipDecisions.find(item => item.label === 'Ensure hotspot IP address')).toMatchObject({ owned: 0, safelyAdoptable: 0, conflicting: 1 });
        expect(conn.write).not.toHaveBeenCalledWith('/ip/address/set', expect.anything());
    });

    test('RouterOS 7 wifi1 is selected when the legacy wlan1 menu is absent', async () => {
        const conn = makeConnection(async (command, params = []) => {
            if (command === '/interface/print') return [{ name: 'wifi1', type: 'wifi' }, { name: 'bridge-hotbando', type: 'bridge' }];
            if (command === '/interface/wireless/print') return Promise.reject(Object.assign(new Error('unknown menu'), { code: 'HB-MIKROTIK-WRITE-FAILED' }));
            if (command === '/interface/wifi/print') return [{ name: 'wifi1', '.id': '*wifi1', disabled: 'false', ssid: 'Old' }];
            if (command === '/interface/bridge/port/print') return [{ interface: 'wifi1', bridge: 'bridge-hotbando' }];
            if (command === '/interface/wireless/set') return Promise.reject(Object.assign(new Error('unknown menu'), { code: 'HB-MIKROTIK-WRITE-FAILED' }));
            if (command === '/ip/hotspot/print') return [{ name: 'hotspot1', comment: 'HotBando manager', '.id': '*hs1', interface: 'bridge-hotbando', 'address-pool': 'hotbando-pool', profile: 'hotbando-hotspot-profile', disabled: 'false' }];
            if (command === '/ip/hotspot/profile/print') return [{ name: 'hotbando-hotspot-profile', '.id': '*1', comment: 'HotBando:hotspot-profile' }];
            if (command === '/ip/hotspot/user/profile/print') return [];
            return undefined;
        });
        mikrotikService.getRouterConnection.mockResolvedValue(conn);

        const result = await routerManager.configureRouter('router-1', {
            serverIP: '10.7.0.1', radiusSecret: 'test-secret', hotspotInterface: 'wlan1', wifiInterface: 'wifi1', ssid: 'HotBando'
        });

        expect(result.success).toBe(true);
        expect(result.config).toMatchObject({ hotspotInterface: 'bridge-hotbando', wifiInterface: 'wifi1' });
        expect(conn.write).toHaveBeenCalledWith('/ip/hotspot/set', expect.arrayContaining(['=.id=*hs1', '=interface=bridge-hotbando']));
        expect(conn.write).toHaveBeenCalledWith('/interface/wifi/set', expect.arrayContaining(['=.id=*wifi1', '=ssid=HotBando']));
    });

    test('existing managed resources are updated on retries instead of added again', async () => {
        const managed = {
            '/ip/route/print': [{ 'dst-address': '0.0.0.0/0', gateway: '192.0.2.1', disabled: 'false', active: 'true' }],
            '/ip/dns/print': [{ 'allow-remote-requests': 'true' }],
            '/interface/print': [{ name: 'wlan1', type: 'wlan' }],
            '/interface/wireless/print': [{ name: 'wlan1', '.id': '*wifi1', disabled: 'false' }],
            '/ip/address/print': [{ '.id': '*a1', address: '10.5.50.1/24', interface: 'wlan1', comment: 'hotbando-hotspot' }],
            '/ip/pool/print': [{ '.id': '*p1', name: 'hotbando-pool', comment: 'HotBando:dhcp-pool' }],
            '/ip/dhcp-server/network/print': [{ '.id': '*n1', address: '10.5.50.0/24', comment: 'HotBando:dhcp-network' }],
            '/ip/dhcp-server/print': [{ '.id': '*d1', name: 'hotbando-dhcp', comment: 'HotBando:dhcp-server' }],
            '/ip/hotspot/print': [{ '.id': '*hs1', name: 'hotspot1', comment: 'HotBando manager', interface: 'wlan1', 'address-pool': 'hotbando-pool', profile: 'hotbando-hotspot-profile', disabled: 'false' }],
            '/ip/hotspot/profile/print': [{ '.id': '*hp1', name: 'hotbando-hotspot-profile', comment: 'HotBando:hotspot-profile' }],
            '/ip/firewall/nat/print': [
                { '.id': '*m1', comment: 'HotBando masquerade', chain: 'srcnat', action: 'masquerade', 'src-address': '10.5.50.0/24' },
                { '.id': '*du', comment: 'HotBando dns', chain: 'dstnat', protocol: 'udp', 'dst-port': '53', 'in-interface': 'wlan1' },
                { '.id': '*dt', comment: 'HotBando dns', chain: 'dstnat', protocol: 'tcp', 'dst-port': '53', 'in-interface': 'wlan1' }
            ],
            '/ip/firewall/filter/print': [
                { '.id': '*fu', comment: 'HotBando DNS', chain: 'input', protocol: 'udp', 'dst-port': '53', 'in-interface': 'wlan1' },
                { '.id': '*ft', comment: 'HotBando DNS', chain: 'input', protocol: 'tcp', 'dst-port': '53', 'in-interface': 'wlan1' }
            ],
            '/radius/print': [{ '.id': '*r1', service: 'hotspot', address: '10.7.0.1', comment: 'HotBando RADIUS' }],
            '/ip/hotspot/user/profile/print': [
                { '.id': '*up1', name: 'hotbando-free', comment: 'HotBando free' },
                { '.id': '*up2', name: 'hotbando-paid', comment: 'HotBando paid' },
                { '.id': '*up3', name: 'hotbando-vip', comment: 'HotBando vip' }
            ]
        };
        let resourceId = 100;
        const conn = makeConnection((command, params = []) => {
            if (command.endsWith('/print')) return managed[command] || [];
            const menu = command.replace(/\/(?:add|set)$/, '');
            const rows = managed[`${menu}/print`] || (managed[`${menu}/print`] = []);
            const values = Object.fromEntries(params
                .filter(value => String(value).startsWith('='))
                .map(value => {
                    const splitAt = String(value).indexOf('=', 1);
                    return [String(value).slice(1, splitAt), String(value).slice(splitAt + 1)];
                }));
            if (command.endsWith('/add')) rows.push({ ...values, '.id': `*new${resourceId++}` });
            if (command.endsWith('/set')) {
                const row = rows.find(item => item['.id'] === values['.id']);
                if (row) Object.assign(row, values);
            }
            return [];
        });
        mikrotikService.getRouterConnection.mockResolvedValue(conn);

        const first = await routerManager.configureRouter('router-1', { serverIP: '10.7.0.1', radiusSecret: 'test-secret' });
        const firstAddCount = conn.write.mock.calls.filter(([command]) => command.endsWith('/add')).length;
        const second = await routerManager.configureRouter('router-1', { serverIP: '10.7.0.1', radiusSecret: 'test-secret' });

        expect(first.failed).toEqual([]);
        expect(first).toMatchObject({ success: true });
        expect(second.success).toBe(true);
        expect(conn.write.mock.calls.filter(([command]) => command.endsWith('/add'))).toHaveLength(firstAddCount);
        for (const menu of ['/ip/address', '/ip/pool', '/ip/dhcp-server/network', '/ip/dhcp-server', '/ip/hotspot', '/ip/firewall/nat', '/ip/firewall/filter', '/radius']) {
            expect(conn.write.mock.calls.some(([command]) => command === `${menu}/set`)).toBe(true);
        }
        expect(first.ownershipDecisions.every(item => item.conflicting === 0)).toBe(true);
        expect(conn.write.mock.calls.filter(([command]) => command === '/ip/hotspot/user/profile/add')).toHaveLength(0);
    });

    test('does not take over an unrelated hotspot server with the default name', async () => {
        const conn = makeConnection(command => {
            if (command === '/ip/hotspot/print') return [{ '.id': '*hs-site', name: 'hotspot1', interface: 'bridge-site', profile: 'site-profile', disabled: 'false' }];
            if (command === '/ip/hotspot/profile/print') return [{ '.id': '*profile-site', name: 'site-profile' }];
            return undefined;
        });
        mikrotikService.getRouterConnection.mockResolvedValue(conn);

        const result = await routerManager.configureRouter('router-1', {
            serverIP: '10.7.0.1', radiusSecret: 'test-secret'
        });

        expect(result.success).toBe(false);
        expect(result.failed.some(item => item.label === 'Ensure hotspot server')).toBe(true);
        expect(conn.write).not.toHaveBeenCalledWith('/ip/hotspot/set', expect.anything());
        expect(conn.write).not.toHaveBeenCalledWith('/ip/hotspot/add', expect.anything());
    });

    test('verification requires the requested RADIUS, NAT and Wi-Fi checks', async () => {
        const conn = makeConnection(async command => {
            if (command === '/ip/hotspot/print') return [{ name: 'hotspot1', comment: 'HotBando manager', profile: 'default', disabled: 'false' }];
            if (command === '/ip/dhcp-server/print') return [{ name: 'hotbando-dhcp', comment: 'HotBando:dhcp-server', disabled: 'false' }];
            if (command === '/radius/print') return [];
            if (command === '/ip/hotspot/profile/print') return [{ name: 'default', 'use-radius': 'true', 'radius-accounting': 'true', 'radius-interim-update': '30s' }];
            if (command === '/ip/firewall/nat/print') return [];
            if (command === '/ip/route/print') return [{
                'dst-address': '0.0.0.0/0', gateway: '192.168.1.1', disabled: 'false', active: 'false'
            }];
            if (command === '/interface/wireless/print') return [];
            if (command === '/interface/wifi/print') return [];
            return [];
        });
        mikrotikService.getRouterConnection.mockResolvedValue(conn);

        const result = await routerManager.verifyConfiguration('router-1', {
            serverIP: '10.7.0.1', hotspotCidr: '10.5.50.0/24',
            requireRadius: true, requireNat: true, requireWifi: true
        });

        expect(result.configured).toBe(false);
        expect(result.checks).toMatchObject({
            hotspotServer: 'ok', dhcp: 'ok', radius: 'not_configured',
            radiusProfile: 'not_configured', accounting: 'not_configured', nat: 'not_configured', wanRoute: 'inactive', wifi: 'not_configured'
        });
        expect(db.execute).not.toHaveBeenCalled();
    });

    test('verification recognizes an accounting-capable RADIUS profile and masquerade rule', async () => {
        const conn = makeConnection(async command => {
            if (command === '/ip/hotspot/print') return [{ name: 'hotspot1', comment: 'HotBando manager', profile: 'hotbando-hotspot-profile', disabled: 'false' }];
            if (command === '/ip/dhcp-server/print') return [{ name: 'hotbando-dhcp', comment: 'HotBando:dhcp-server', disabled: 'false' }];
            if (command === '/radius/print') return [{ address: '10.7.0.1', service: 'hotspot', comment: 'HotBando RADIUS' }];
            if (command === '/ip/hotspot/profile/print') return [{
                name: 'hotbando-hotspot-profile', comment: 'HotBando:hotspot-profile', 'use-radius': 'true', 'radius-accounting': 'true', 'radius-interim-update': '30s'
            }];
            if (command === '/ip/firewall/nat/print') return [{
                comment: 'HotBando masquerade', chain: 'srcnat', action: 'masquerade', 'src-address': '10.5.50.0/24'
            }];
            if (command === '/ip/route/print') return [{ 'dst-address': '0.0.0.0/0', gateway: '192.168.1.1', disabled: 'false', active: 'true' }];
            return undefined;
        });
        mikrotikService.getRouterConnection.mockResolvedValue(conn);

        const result = await routerManager.verifyConfiguration('router-1', { serverIP: '10.7.0.1' });

        expect(result.configured).toBe(true);
        expect(result.checks).toMatchObject({
            hotspotServer: 'ok', dhcp: 'ok', radius: 'ok', radiusProfile: 'ok',
            accounting: 'ok', nat: 'ok', wanRoute: 'ok', wifi: 'ok'
        });
        expect(db.execute).toHaveBeenCalledWith(
            expect.stringContaining('setup_status = "configured"'), ['router-1']
        );
    });
});
