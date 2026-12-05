// utils/routerManager.js
// Router lifecycle manager: register, configure (hotspot/DHCP/DNS/NAT/RADIUS), verify
const db = require('../config/database');
const mikrotikService = require('./mikrotik');
const logger = require('./logger');
const { encrypt } = require('./encryption');
const { resolveRouterIdentity, normalizeSerial, routerIdFromSerial } = require('./routerIdentity');

const DEFAULT_HOTSPOT_INTERFACE = 'wlan1';
const DEFAULT_HOTSPOT_IP = process.env.HOTSPOT_IP || '10.5.50.1';
const DEFAULT_HOTSPOT_NET = process.env.HOTSPOT_SUBNET || '10.5.50.0';
const DEFAULT_SSID = 'HotBando-Free-WiFi';

function routerWhere(routerID) {
    const isNumericId = /^\d+$/.test(String(routerID));
    return {
        clause: isNumericId ? 'id = ?' : 'router_id = ?',
        value: isNumericId ? parseInt(routerID) : routerID
    };
}

function isUnsupportedMenu(error) {
    const message = `${error?.message || ''} ${error?.cause?.message || ''}`.toLowerCase();
    return /unknown menu|unknown command|no such command|invalid path|bad command name/.test(message);
}

async function inspectWanRoute(conn) {
    const routes = await conn.write('/ip/route/print');
    const defaultRoutes = routes.filter(route => route['dst-address'] === '0.0.0.0/0');
    const activeRoute = defaultRoutes.find(route =>
        route.disabled !== 'true' && route.disabled !== true &&
        (route.active === 'true' || route.active === true) && !!route.gateway
    );
    return {
        defaultRouteExists: defaultRoutes.length > 0,
        activeDefaultRoute: !!activeRoute,
        activeGateway: activeRoute ? activeRoute.gateway : null
    };
}

/**
 * Register (or update) a router in the database
 */
async function registerVerifiedRouter({ serialNumber, expectedRouterID, routerName, host, port = 8728, user = 'admin', password, ssid = DEFAULT_SSID, model = null, firmware = null }) {
    try {
        const normalizedSerial = normalizeSerial(serialNumber);
        if (!normalizedSerial || !host || !password) {
            return { success: false, message: 'A verified physical serial, host, and explicit router password are required' };
        }
        const identity = await resolveRouterIdentity({ serial: serialNumber }, db);
        const routerID = identity.router?.router_id || routerIdFromSerial(serialNumber);
        if (expectedRouterID) {
            const [requestedRows] = await db.execute(
                'SELECT id, serial_number_normalized FROM mikrotiks WHERE router_id = ? LIMIT 2', [expectedRouterID]
            );
            if (requestedRows.length > 1 || (requestedRows.length === 1 &&
                (requestedRows[0].serial_number_normalized !== normalizedSerial ||
                 (identity.router && requestedRows[0].id !== identity.router.id)))) {
                return { success: false, code: 'ROUTER_IDENTITY_CONFLICT', message: 'Requested router ID belongs to a different physical router' };
            }
        }
        const encryptedPassword = encrypt(password);
        const [hostRows] = await db.execute(
            'SELECT id, router_id, serial_number_normalized FROM mikrotiks WHERE host = ?',
            [host]
        );
        if (hostRows.some(row => row.id !== identity.router?.id && row.serial_number_normalized !== normalizedSerial)) {
            return { success: false, code: 'ROUTER_IDENTITY_CONFLICT', message: 'The host is already assigned to a different physical router' };
        }

        if (identity.router) {
            await db.execute(
                `UPDATE mikrotiks SET
                    router_name = ?, host = ?, port = ?, \`user\` = ?, password = ?, ssid = ?,
                    serial_number = ?, model = COALESCE(?, model), firmware_version = COALESCE(?, firmware_version)
                WHERE id = ? AND serial_number_normalized = ?`,
                [routerName || identity.router.router_name || `Router-${routerID}`, host, port, user, encryptedPassword, ssid,
                    String(serialNumber).trim(), model, firmware, identity.router.id, normalizedSerial]
            );
            return { success: true, message: 'Verified physical router updated', data: { routerID, routerName: routerName || identity.router.router_name || `Router-${routerID}` } };
        }

        const [result] = await db.execute(
            `INSERT INTO mikrotiks (router_id, router_name, host, port, \`user\`, password, ssid, serial_number, model, firmware_version, status, setup_status, setup_step)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'offline', 'pending', 1)`,
            [routerID, routerName || `Router-${routerID}`, host, port, user, encryptedPassword, ssid, String(serialNumber).trim(), model, firmware]
        );

        return {
            success: true,
            message: 'Router registered successfully',
            data: { id: result.insertId, routerID, routerName: routerName || `Router-${routerID}` }
        };
    } catch (error) {
        logger.error('addRouter error:', error.message);
        return { success: false, code: error.code, message: error.message };
    }
}

// Kept as a compatibility entry point for existing callers. It cannot create
// a record from an arbitrary/random ID: a verified physical serial is required.
async function addRouter(options = {}) {
    return registerVerifiedRouter(options);
}

/**
 * Configure a router with hotspot, DHCP, DNS, NAT, walled garden and RADIUS
 */
async function configureRouter(routerID, options = {}) {
    const {
        serverIP,
        radiusSecret = process.env.RADIUS_SECRET || '',
        hotspotInterface = DEFAULT_HOTSPOT_INTERFACE,
        hotspotIP = DEFAULT_HOTSPOT_IP,
        hotspotNet = DEFAULT_HOTSPOT_NET,
        ssid = DEFAULT_SSID,
        wifiInterface = hotspotInterface,
        routerName
    } = options;

    if (!serverIP) {
        return { success: false, message: 'Server IP is required for RADIUS configuration' };
    }
    if (!radiusSecret) {
        return { success: false, message: 'RADIUS shared secret is required; no router settings were changed' };
    }

    // HOTSPOT_SUBNET is often configured as "10.5.50.0" (no prefix).
    const hotspotCidr = String(hotspotNet || '').includes('/')
        ? String(hotspotNet)
        : `${hotspotNet || '10.5.50.0'}/24`;
    const [hotspotNetBase, hotspotPrefixLen = '24'] = hotspotCidr.split('/');
    const hotspotNetPrefix = hotspotNetBase.replace(/\.\d+$/, '');

    let conn;
    try {
        conn = await mikrotikService.getRouterConnection(routerID);
    } catch (error) {
        return { success: false, message: 'Cannot connect to router: ' + error.message };
    }

    let wan;
    try {
        wan = await inspectWanRoute(conn);
    } catch (error) {
        return { success: false, message: 'WAN route preflight could not be verified; no router settings were changed', failed: [{ label: 'WAN preflight', error: error.message }] };
    }
    if (!wan.activeDefaultRoute) {
        return {
            success: false,
            message: wan.defaultRouteExists
                ? 'An IPv4 default route exists but is not active; WAN must be configured before HotBando setup'
                : 'No IPv4 default route exists; configure WAN before HotBando setup',
            checks: { wanRoute: wan },
            failed: [{ label: 'WAN preflight', error: 'active IPv4 default route required; WAN settings were not modified' }]
        };
    }

    const executed = [];
    const failed = [];
    const ownershipDecisions = [];

    // Router DNS is global operator configuration. Never replace its upstream
    // servers; require local DNS service to be enabled before captive DNS rules.
    try {
        const dnsRows = await conn.write('/ip/dns/print');
        const dns = dnsRows[0] || {};
        if (!(dns['allow-remote-requests'] === 'true' || dns['allow-remote-requests'] === true)) {
            return { success: false, message: 'Router DNS remote requests are disabled; enable local DNS explicitly before setup', failed: [{ label: 'DNS preflight', error: 'operator-managed DNS settings were left unchanged' }] };
        }
    } catch (error) {
        return { success: false, message: 'DNS readiness could not be verified; no router settings were changed', failed: [{ label: 'DNS preflight', error: error.message }] };
    }

    // Make managed resources converge on retries: update exactly one matching
    // resource, create it if absent, and fail safely on ambiguous duplicates.
    async function ensure(label, menu, identifiesResource, ownerComment, params = [], legacyOwnerComments = []) {
        try {
            const rows = await conn.write(`${menu}/print`);
            const sameIdentity = rows.filter(identifiesResource);
            const owned = sameIdentity.filter(item => item.comment === ownerComment);
            const adoptable = sameIdentity.filter(item => legacyOwnerComments.includes(item.comment));
            const unrelated = rows.filter(item => !identifiesResource(item));
            ownershipDecisions.push({
                label,
                owned: owned.length,
                safelyAdoptable: adoptable.length,
                conflicting: sameIdentity.length - owned.length - adoptable.length,
                unrelated: unrelated.length
            });
            const matches = [...owned, ...adoptable];
            if (matches.length > 1 || (sameIdentity.length > 0 && matches.length !== sameIdentity.length)) {
                throw new Error(`Multiple existing resources match managed ${menu} identity`);
            }
            if (matches.length === 0 && sameIdentity.length > 0) {
                throw new Error(`An unmanaged ${menu} resource conflicts with the requested HotBando identity`);
            }
            if (matches.length === 1) {
                if (!matches[0]['.id']) throw new Error(`Matching ${menu} resource has no RouterOS id`);
                const managedParams = params.filter(value => !String(value).startsWith('=comment='));
                await conn.write(`${menu}/set`, [`=.id=${matches[0]['.id']}`, ...managedParams, `=comment=${ownerComment}`]);
                executed.push(`${label} (${owned.length ? 'updated owned' : 'adopted legacy marker'})`);
            } else {
                const managedParams = params.filter(value => !String(value).startsWith('=comment='));
                await conn.write(`${menu}/add`, [...managedParams, `=comment=${ownerComment}`]);
                executed.push(`${label} (created)`);
            }
        } catch (error) {
            failed.push({ label, error: error.message });
            logger.error(`❌ ${label} on ${routerID}: ${error.message}`);
        }
    }

    // Resolve legacy wlan* and RouterOS 7 wifi* radios. If the configured
    // hotspot interface is a bridge, keep it and still update the first radio.
    const interfaces = await conn.write('/interface/print');
    const requestedInterface = interfaces.find(item => item.name === hotspotInterface);
    let radioRows = [];
    let radioMenu = '/interface/wireless';
    try {
        radioRows = await conn.write('/interface/wireless/print');
    } catch (error) {
        if (!isUnsupportedMenu(error)) throw error;
        radioMenu = '/interface/wifi';
        radioRows = await conn.write('/interface/wifi/print');
    }
    const selectedRadio = radioRows.find(item => item.name === wifiInterface) || null;
    if (!selectedRadio) {
        return {
            success: false,
            message: `Configured wireless interface "${wifiInterface}" was not found; no router settings were changed`,
            failed: [{ label: 'Wireless interface selection', error: 'explicit matching interface required' }]
        };
    }
    const wirelessInterface = selectedRadio.name;
    let hotspotIface = requestedInterface ? hotspotInterface : wirelessInterface;

    // A hotspot on a bridge port is bypassed by the bridge. Resolve the radio's
    // containing bridge unless the operator explicitly selected a bridge.
    if (!requestedInterface || requestedInterface.type !== 'bridge') {
        try {
            const ports = await conn.write('/interface/bridge/port/print');
            const port = ports.find(item => item.interface === wirelessInterface);
            if (port && port.bridge) {
                hotspotIface = port.bridge;
                logger.info(`ℹ️ ${wirelessInterface} is bridged; using ${hotspotIface} for the hotspot`);
            }
        } catch (error) {
            if (!isUnsupportedMenu(error)) throw error;
            // No bridge menu / package on this RouterOS version.
        }
    }

    // Update setup progress
    const w = routerWhere(routerID);
    await db.execute(
        `UPDATE mikrotiks SET setup_status = "configuring", setup_step = 3 WHERE ${w.clause}`,
        [w.value]
    );

    // Hotspot IP address on the selected interface.
    await ensure('Ensure hotspot IP address', '/ip/address', item =>
        item.address === `${hotspotIP}/${hotspotPrefixLen}`, 'HotBando:hotspot-address', [
        `=address=${hotspotIP}/${hotspotPrefixLen}`,
        `=interface=${hotspotIface}`,
        `=comment=HotBando:hotspot-address`
    ], ['hotbando-hotspot']);

    // 3. DHCP pool + server + network
    await ensure('Ensure DHCP pool', '/ip/pool', item => item.name === 'hotbando-pool', 'HotBando:dhcp-pool', [
        `=name=hotbando-pool`,
        `=ranges=${hotspotNetPrefix}.100-${hotspotNetPrefix}.200`
    ]);
    await ensure('Ensure DHCP network', '/ip/dhcp-server/network', item => item.address === hotspotCidr, 'HotBando:dhcp-network', [
        `=address=${hotspotCidr}`,
        `=gateway=${hotspotIP}`,
        `=dns-server=${hotspotIP}`
    ]);
    await ensure('Ensure DHCP server', '/ip/dhcp-server', item => item.name === 'hotbando-dhcp', 'HotBando:dhcp-server', [
        `=name=hotbando-dhcp`,
        `=interface=${hotspotIface}`,
        `=address-pool=hotbando-pool`,
        `=disabled=no`
    ]);

    // 4b. Captive-portal detection hosts -> hotspot gateway. Keep these OUT of
    // the walled garden so the phone's probe is intercepted and the OS opens
    // the portal instead of deciding that the internet already works.
    const captiveHosts = [
        'connectivitycheck.gstatic.com',
        'connectivitycheck.android.com',
        'captive.apple.com',
        'msftconnecttest.com',
        'www.msftconnecttest.com',
        'msftncsi.com',
        'www.msftncsi.com',
        'detectportal.firefox.com',
        'nmcheck.gnome.org'
    ];
    for (const host of captiveHosts) {
        await ensure(`Ensure captive DNS ${host}`, '/ip/dns/static', item =>
            item.name === host, 'HotBando captive', [
            `=name=${host}`,
            `=address=${hotspotIP}`,
            `=ttl=1m`,
            `=comment=HotBando captive`
        ]);
    }

    // Force every client DNS query through the router so the entries above are
    // actually used (clients otherwise keep using the upstream DNS from DHCP).
    await ensure('Redirect DNS (UDP)', '/ip/firewall/nat', item =>
        item.chain === 'dstnat' && item.protocol === 'udp' && item['dst-port'] === '53' && item['in-interface'] === hotspotIface, 'HotBando dns', [
        `=chain=dstnat`,
        `=protocol=udp`,
        `=dst-port=53`,
        `=in-interface=${hotspotIface}`,
        `=action=redirect`,
        `=to-ports=53`,
        `=comment=HotBando dns`
    ]);
    await ensure('Redirect DNS (TCP)', '/ip/firewall/nat', item =>
        item.chain === 'dstnat' && item.protocol === 'tcp' && item['dst-port'] === '53' && item['in-interface'] === hotspotIface, 'HotBando dns', [
        `=chain=dstnat`,
        `=protocol=tcp`,
        `=dst-port=53`,
        `=in-interface=${hotspotIface}`,
        `=action=redirect`,
        `=to-ports=53`,
        `=comment=HotBando dns`
    ]);
    // DNS from unauthorized clients must reach the router itself.
    await ensure('Accept DNS (UDP)', '/ip/firewall/filter', item =>
        item.chain === 'input' && item.protocol === 'udp' && item['dst-port'] === '53' && item['in-interface'] === hotspotIface, 'HotBando DNS', [
        `=chain=input`,
        `=protocol=udp`,
        `=dst-port=53`,
        `=in-interface=${hotspotIface}`,
        `=action=accept`,
        `=place-before=0`,
        `=comment=HotBando DNS`
    ]);
    await ensure('Accept DNS (TCP)', '/ip/firewall/filter', item =>
        item.chain === 'input' && item.protocol === 'tcp' && item['dst-port'] === '53' && item['in-interface'] === hotspotIface, 'HotBando DNS', [
        `=chain=input`,
        `=protocol=tcp`,
        `=dst-port=53`,
        `=in-interface=${hotspotIface}`,
        `=action=accept`,
        `=place-before=0`,
        `=comment=HotBando DNS`
    ]);

    // 5. Hotspot server + profile
    // Keep HotBando settings in a dedicated owned profile. Never modify an
    // operator's default/current profile just because hotspot1 points at it.
    await ensure('Ensure HotBando hotspot profile', '/ip/hotspot/profile', item =>
        item.name === 'hotbando-hotspot-profile', 'HotBando:hotspot-profile', [
        '=name=hotbando-hotspot-profile',
        `=hotspot-address=${hotspotIP}`,
        '=html-directory=hotspot',
        '=use-radius=yes',
        '=radius-accounting=yes',
        '=radius-interim-update=30s',
        '=login-by=http-pap,http-chap,mac'
    ]);
    await ensure('Ensure hotspot server', '/ip/hotspot', item =>
        item.name === 'hotspot1', 'HotBando manager', [
        `=name=hotspot1`,
        `=interface=${hotspotIface}`,
        `=address-pool=hotbando-pool`,
        `=addresses-per-mac=1`,
        `=profile=hotbando-hotspot-profile`,
        `=disabled=no`
    ]);

    // Local user profiles referenced when a portal user is authorised.
    const localProfiles = [
        ['hotbando-free', '3M/3M 512K/512K 2000/2000', '30m', '2h'],
        ['hotbando-paid', '12M/12M 1M/1M 5000/5000', '1h', '24h'],
        ['hotbando-vip', '50M/50M 5M/5M 10000/10000', '2h', '168h']
    ];
    for (const [name, rateLimit, idleTimeout, sessionTimeout] of localProfiles) {
        const marker = `HotBando ${name.replace('hotbando-', '')}`;
        await ensure(`Ensure local profile ${name}`, '/ip/hotspot/user/profile', item =>
            item.name === name, marker, [
            `=name=${name}`,
            `=rate-limit=${rateLimit}`,
            `=idle-timeout=${idleTimeout}`,
            `=session-timeout=${sessionTimeout}`
        ]);
    }

    // 6. Firewall: NAT masquerade + walled garden
    await ensure('Ensure NAT masquerade', '/ip/firewall/nat', item =>
        item.chain === 'srcnat' && item.action === 'masquerade' && item['src-address'] === hotspotCidr, 'HotBando masquerade', [
        `=chain=srcnat`,
        `=src-address=${hotspotCidr}`,
        `=action=masquerade`,
        `=comment=HotBando masquerade`
    ]);

    // The portal host (and bare server IP) must be reachable before login.
    const portalHost = (() => {
        try {
            return new URL(process.env.PUBLIC_BASE_URL || process.env.APP_URL || `https://${process.env.SERVER_PUBLIC_HOST || 'hotbandowifi.online'}`).hostname;
        } catch (e) {
            return process.env.SERVER_PUBLIC_HOST || 'hotbandowifi.online';
        }
    })();
    const serverIp = process.env.SERVER_PUBLIC_IP || '';
    const portalHosts = [portalHost];
    if (!/^www\./i.test(portalHost)) portalHosts.push(`www.${portalHost}`);
    for (const host of portalHosts) {
        await ensure(`Allow portal host ${host}`, '/ip/hotspot/walled-garden', item =>
            item['dst-host'] === host && item.action === 'allow', 'HotBando portal', [
            `=dst-host=${host}`,
            `=action=allow`,
            `=comment=HotBando portal`
        ]);
    }
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(serverIp)) {
        // IP-based walled-garden entries use a separate menu and action=accept.
        await ensure('Allow portal IP', '/ip/hotspot/walled-garden/ip', item =>
            item['dst-address'] === serverIp && item.action === 'accept', 'HotBando portal', [
            `=dst-address=${serverIp}`,
            `=action=accept`,
            `=comment=HotBando portal`
        ]);
    }
    await ensure('Allow DNS (UDP)', '/ip/hotspot/walled-garden/ip', item =>
        item.protocol === 'udp' && item['dst-port'] === '53' && item.action === 'accept', 'HotBando DNS', [
        `=protocol=udp`,
        `=dst-port=53`,
        `=action=accept`,
        `=comment=HotBando DNS`
    ]);
    await ensure('Allow DNS (TCP)', '/ip/hotspot/walled-garden/ip', item =>
        item.protocol === 'tcp' && item['dst-port'] === '53' && item.action === 'accept', 'HotBando DNS', [
        `=protocol=tcp`,
        `=dst-port=53`,
        `=action=accept`,
        `=comment=HotBando DNS`
    ]);

    // 7. RADIUS server pointing to HotBando. Leave global incoming-RADIUS
    // listener settings untouched; they are not needed for authentication or accounting.
    {
        await ensure('Ensure RADIUS server', '/radius', item =>
            String(item.service || '').split(',').map(value => value.trim()).includes('hotspot') && item.address === serverIP, 'HotBando RADIUS', [
            `=service=hotspot`,
            `=address=${serverIP}`,
            `=secret=${radiusSecret}`,
            `=src-address=0.0.0.0`,
            `=timeout=3000ms`
        ]);
    }

    // 8. Wireless SSID (radio interface, not the bridge)
    //    RouterOS 6 exposes /interface/wireless; RouterOS 7 hAP ax uses
    //    /interface/wifi (wifi1, wifi2, ...). Try both so neither is missed.
    try {
        if (!selectedRadio || !selectedRadio['.id']) throw new Error('Selected wireless interface has no RouterOS resource ID');
        const params = radioMenu === '/interface/wireless'
            ? [`=.id=${selectedRadio['.id']}`, `=ssid=${ssid}`, '=mode=ap-bridge', '=disabled=no']
            : [`=.id=${selectedRadio['.id']}`, `=ssid=${ssid}`, '=disabled=no'];
        await conn.write(`${radioMenu}/set`, params);
        executed.push(`Set wireless SSID (${radioMenu})`);
    } catch (error) {
        failed.push({ label: 'Set wireless SSID', error: error.message });
        logger.error(`❌ Set wireless SSID on ${routerID}: ${error.message}`);
    }

    const success = failed.length === 0;
    // Configuration commands only mean that writes completed. The caller must
    // run verifyConfiguration before this router can be marked configured.
    await db.execute(
        `UPDATE mikrotiks SET ssid = ?, setup_status = ?, setup_step = ? WHERE ${w.clause}`,
        [ssid, success ? 'configuring' : 'failed', success ? 5 : 3, w.value]
    );

    return {
        success,
        message: success
            ? 'Router setup commands completed; verification required'
            : `Configuration incomplete: ${failed.length} command(s) failed`,
        config: {
            serverIP,
            radiusSecretConfigured: !!(serverIP && radiusSecret),
            hotspotInterface: hotspotIface,
            wifiInterface: wirelessInterface,
            hotspotIP,
            hotspotNet,
            ssid
        },
        executed,
        failed,
        ownershipDecisions
    };
}

/**
 * Verify a router's configuration status
 */
async function verifyConfiguration(routerID, options = {}) {
    const checks = {
        hotspotServer: 'unknown',
        dhcp: 'unknown',
        radius: 'unknown',
        radiusProfile: 'unknown',
        accounting: 'unknown',
        nat: 'unknown',
        wanRoute: 'unknown',
        wifi: 'unknown'
    };

    let conn = null;
    let activeHotspotServer = null;
    try {
        conn = await mikrotikService.getRouterConnection(routerID);
    } catch (error) {
        return { configured: false, message: 'Router offline: ' + error.message, checks };
    }

    // Check hotspot server
    try {
        const hotspots = await conn.write('/ip/hotspot/print');
        activeHotspotServer = hotspots.find(h =>
            h.comment === 'HotBando manager' && (h.disabled === 'false' || h.disabled === false)
        ) || null;
        checks.hotspotServer = activeHotspotServer ? 'ok' : 'not_configured';
    } catch (e) {
        checks.hotspotServer = 'error';
    }

    // Check DHCP server
    try {
        const dhcp = await conn.write('/ip/dhcp-server/print');
        const server = dhcp.find(item => item.name === 'hotbando-dhcp' && item.comment === 'HotBando:dhcp-server' && (item.disabled === 'false' || item.disabled === false));
        checks.dhcp = server ? 'ok' : 'not_configured';
    } catch (e) {
        checks.dhcp = 'error';
    }

    // Check RADIUS
    try {
        const radius = await conn.write('/radius/print');
        const radiusServer = radius.find(r =>
            (r.service === 'hotspot' || (r.service || '').includes('hotspot')) &&
            r.comment === 'HotBando RADIUS' &&
            (!options.serverIP || r.address === options.serverIP)
        );
        checks.radius = radiusServer ? 'ok' : 'not_configured';
    } catch (e) {
        checks.radius = 'error';
    }

    try {
        const profiles = await conn.write('/ip/hotspot/profile/print');
        const radiusProfile = activeHotspotServer
            ? profiles.find(profile => profile.name === 'hotbando-hotspot-profile' && profile.comment === 'HotBando:hotspot-profile' && activeHotspotServer.profile === profile.name)
            : null;
        const useRadius = radiusProfile && (radiusProfile['use-radius'] === 'true' || radiusProfile['use-radius'] === true);
        checks.radiusProfile = useRadius ? 'ok' : 'not_configured';
        const accountingEnabled = radiusProfile &&
            (radiusProfile['radius-accounting'] === 'true' || radiusProfile['radius-accounting'] === true) &&
            !!radiusProfile['radius-interim-update'] &&
            !['0s', '00:00:00'].includes(String(radiusProfile['radius-interim-update']));
        checks.accounting = accountingEnabled ? 'ok' : 'not_configured';
    } catch (e) {
        checks.radiusProfile = 'error';
        checks.accounting = 'error';
    }

    try {
        const nat = await conn.write('/ip/firewall/nat/print');
        const masquerade = nat.find(rule =>
            rule.chain === 'srcnat' && rule.action === 'masquerade' &&
            rule.comment === 'HotBando masquerade' &&
            (!options.hotspotCidr || rule['src-address'] === options.hotspotCidr)
        );
        checks.nat = masquerade ? 'ok' : 'not_configured';
    } catch (e) {
        checks.nat = 'error';
    }

    // Preserve operator-managed WAN configuration; require an active route.
    try {
        const wan = await inspectWanRoute(conn);
        checks.wanRoute = wan.activeDefaultRoute ? 'ok' : (wan.defaultRouteExists ? 'inactive' : 'not_configured');
    } catch (e) {
        checks.wanRoute = 'error';
    }

    // Check wireless (RouterOS 6 /interface/wireless or RouterOS 7 /interface/wifi)
    try {
        const wireless = await conn.write('/interface/wireless/print');
        const wlan = wireless.find(w =>
            (!options.wifiInterface || w.name === options.wifiInterface) &&
            (w.disabled === 'false' || w.disabled === false) &&
            (!options.ssid || w.ssid === options.ssid)
        );
        checks.wifi = wlan ? 'ok' : 'not_configured';
    } catch (e) {
        try {
            const wifi = await conn.write('/interface/wifi/print');
            const radio = wifi.find(w =>
                (!options.wifiInterface || w.name === options.wifiInterface) &&
                (w.disabled === 'false' || w.disabled === false) &&
                (!options.ssid || w.ssid === options.ssid || w['configuration.ssid'] === options.ssid)
            );
            checks.wifi = radio ? 'ok' : 'not_configured';
        } catch (e2) {
            checks.wifi = 'error';
        }
    }

    const requiredChecks = ['hotspotServer', 'dhcp', 'radius', 'radiusProfile', 'accounting', 'nat', 'wanRoute'];
    if (options.requireWifi) requiredChecks.push('wifi');
    const configured = requiredChecks.every(name => checks[name] === 'ok');

    // Persist verified status
    if (configured) {
        const w = routerWhere(routerID);
        await db.execute(
            `UPDATE mikrotiks SET setup_status = "configured", setup_step = 6, setup_completed_at = COALESCE(setup_completed_at, NOW()), status = "online" WHERE ${w.clause}`,
            [w.value]
        );
    }

    return { configured, checks };
}

module.exports = {
    addRouter,
    registerVerifiedRouter,
    configureRouter,
    verifyConfiguration,
    inspectWanRoute
};
