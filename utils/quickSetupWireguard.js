'use strict';

const OWNER_PREFIX = 'HotBando:quick-wg:';
const INTERFACE_NAME = 'wg-hotbando';

function equals(actual, expected) {
    return String(actual ?? '') === String(expected ?? '');
}

function requireSingle(rows, description) {
    if (rows.length > 1) throw new Error(`Conflicting duplicate RouterOS resources found for ${description}`);
    return rows[0] || null;
}

async function ensureOwnedResource({ conn, menu, rows, identity, owner, params, description, adoptable = () => false }) {
    const matches = rows.filter(identity);
    const existing = requireSingle(matches, description);
    if (existing) {
        if (existing.comment !== owner && (existing.comment || !adoptable(existing))) {
            throw new Error(`${description} already exists without verified HotBando ownership; it was left unchanged`);
        }
        if (!existing['.id']) throw new Error(`${description} is marked as managed but has no RouterOS ID`);
        await conn.write(`${menu}/set`, [`=.id=${existing['.id']}`, ...params, `=comment=${owner}`]);
    } else {
        await conn.write(`${menu}/add`, [...params, `=comment=${owner}`]);
    }
    const refreshed = await conn.write(`${menu}/print`);
    const verified = requireSingle(refreshed.filter(identity), description);
    if (!verified || verified.comment !== owner || params.some(param => {
        const split = param.slice(1).split('=');
        const key = split.shift();
        if (key === 'private-key') return false; // RouterOS may omit secrets from readback.
        return !equals(verified[key], split.join('='));
    })) {
        throw new Error(`${description} did not match the requested configuration after RouterOS accepted the command`);
    }
    return verified;
}

async function ensureRouterWireGuard({ conn, routerKeys, serverKeys, assignedIp, serverIp, serverEndpoint, listenPort }) {
    if (!routerKeys?.privateKey || !routerKeys?.publicKey || !serverKeys?.publicKey || !assignedIp || !serverIp || !serverEndpoint || !listenPort) {
        throw new Error('WireGuard configuration is incomplete');
    }
    const interfaceOwner = `${OWNER_PREFIX}interface`;
    const ifaceRows = await conn.write('/interface/wireguard/print');
    const iface = await ensureOwnedResource({
        conn, menu: '/interface/wireguard', rows: ifaceRows,
        identity: row => row.name === INTERFACE_NAME || row.comment === interfaceOwner,
        owner: interfaceOwner, description: `WireGuard interface ${INTERFACE_NAME}`,
        params: [`=name=${INTERFACE_NAME}`, '=listen-port=13231', `=private-key=${routerKeys.privateKey}`],
        // A matching persisted keypair plus exact interface identity/config is cryptographic evidence
        // that this is the same HotBando interface. Conflicting or unverifiable interfaces are never adopted.
        adoptable: row => row['public-key'] === routerKeys.publicKey && equals(row['listen-port'], '13231')
    });
    if (iface['.id'] == null || iface['public-key'] !== routerKeys.publicKey) {
        throw new Error('Managed WireGuard interface public key could not be verified after configuration');
    }

    await ensureOwnedResource({
        conn, menu: '/interface/wireguard/peers',
        rows: await conn.write('/interface/wireguard/peers/print'),
        identity: row => row['public-key'] === serverKeys.publicKey || row.comment === `${OWNER_PREFIX}peer`,
        owner: `${OWNER_PREFIX}peer`, description: 'WireGuard server peer',
        params: [
            `=interface=${INTERFACE_NAME}`, `=public-key=${serverKeys.publicKey}`,
            `=endpoint-address=${serverEndpoint}`, `=endpoint-port=${listenPort}`,
            `=allowed-address=${serverIp}/32`, '=persistent-keepalive=25s'
        ]
    });
    await ensureOwnedResource({
        conn, menu: '/ip/address', rows: await conn.write('/ip/address/print'),
        identity: row => row.address === `${assignedIp}/32` || row.comment === `${OWNER_PREFIX}address`,
        owner: `${OWNER_PREFIX}address`, description: `WireGuard address ${assignedIp}`,
        params: [`=address=${assignedIp}/32`, `=interface=${INTERFACE_NAME}`]
    });
    await ensureOwnedResource({
        conn, menu: '/ip/route', rows: await conn.write('/ip/route/print'),
        identity: row => row['dst-address'] === `${serverIp}/32` || row.comment === `${OWNER_PREFIX}route`,
        owner: `${OWNER_PREFIX}route`, description: `WireGuard route ${serverIp}/32`,
        params: [`=dst-address=${serverIp}/32`, `=gateway=${INTERFACE_NAME}`]
    });

    const firewallRules = [
        ['input', 'HotBando:quick-wg:firewall-input', ['=chain=input', '=protocol=udp', '=dst-port=13231', '=action=accept']],
        ['forward-in', 'HotBando:quick-wg:firewall-forward-in', [`=chain=forward`, `=in-interface=${INTERFACE_NAME}`, '=action=accept']],
        ['forward-out', 'HotBando:quick-wg:firewall-forward-out', [`=chain=forward`, `=out-interface=${INTERFACE_NAME}`, '=action=accept']]
    ];
    const existingRules = await conn.write('/ip/firewall/filter/print');
    for (const [id, owner, params] of firewallRules) {
        const tuple = Object.fromEntries(params.map(param => {
            const [key, ...value] = param.slice(1).split('=');
            return [key, value.join('=')];
        }));
        await ensureOwnedResource({
            conn, menu: '/ip/firewall/filter', rows: existingRules,
            identity: row => row.comment === owner || Object.entries(tuple).every(([key, value]) => equals(row[key], value)),
            owner, description: `WireGuard firewall rule ${id}`, params
        });
    }
    // The previous flow also narrowed /ip/service api's address list. That is
    // intentionally deferred: overwriting an operator ACL can sever the only
    // management path before the new tunnel is confirmed. It is optional to
    // tunnel establishment and is not applied by this quick-setup path.
    return { interfaceName: INTERFACE_NAME, assignedIp };
}

async function loadOrCreateRouterKeys({ db, routerId, wireguardService }) {
    const [rows] = await db.execute(
        `SELECT wireguard_ip, wireguard_public_key, wireguard_private_key, wireguard_preshared_key
         FROM mikrotiks WHERE router_id = ? LIMIT 1`, [routerId]
    );
    if (!rows.length) throw new Error('Verified router registration was not found in the database');
    const saved = rows[0];
    const values = [saved.wireguard_ip, saved.wireguard_public_key, saved.wireguard_private_key];
    if (values.every(Boolean)) {
        return {
            assignedIp: saved.wireguard_ip,
            routerKeys: { publicKey: saved.wireguard_public_key, privateKey: saved.wireguard_private_key },
            presharedKey: saved.wireguard_preshared_key || ''
        };
    }
    if (values.some(Boolean)) throw new Error('Saved WireGuard identity is incomplete; refusing to replace a partial router identity');
    const assignedIp = await wireguardService.getNextAvailableIp();
    return {
        assignedIp,
        routerKeys: wireguardService.generateKeyPair(),
        presharedKey: wireguardService.generatePresharedKey()
    };
}

async function persistRouterWireGuard({ db, routerId, assignedIp, routerKeys, presharedKey }) {
    const [result] = await db.execute(`
        UPDATE mikrotiks SET wireguard_ip=?, wireguard_public_key=?, wireguard_private_key=?,
            wireguard_preshared_key=?, wireguard_configured=0, setup_status='configuring',
            setup_completed_at=NULL, updated_at=NOW()
        WHERE router_id=?
    `, [assignedIp, routerKeys.publicKey, routerKeys.privateKey, presharedKey || '', routerId]);
    if (!result?.affectedRows) throw new Error('WireGuard identity could not be saved for the registered router');
}

async function verifyFreshPeerHandshake({ wireguardService, publicKey, timeoutMs = 30000, intervalMs = 1000, sleep = ms => new Promise(resolve => setTimeout(resolve, ms)) }) {
    const deadline = Date.now() + timeoutMs;
    let lastStatus = null;
    do {
        lastStatus = await wireguardService.getServerStatus();
        const handshake = Number(lastStatus?.peerHandshakes?.[publicKey]) || 0;
        const ageSeconds = Date.now() / 1000 - handshake;
        if (lastStatus?.running && handshake > 0 && ageSeconds >= 0 && ageSeconds <= 180) return lastStatus;
        if (Date.now() >= deadline) break;
        await sleep(Math.min(intervalMs, Math.max(0, deadline - Date.now())));
    } while (Date.now() <= deadline);
    throw new Error('No fresh WireGuard handshake was verified for this router; setup remains incomplete');
}

async function markQuickSetupFailed(db, routerId) {
    await db.execute(`UPDATE mikrotiks SET setup_status='failed', setup_completed_at=NULL WHERE router_id=?`, [routerId]);
}

async function provisionQuickSetup({ conn, db, wireguardService, routerId, routerKeys, serverKeys, assignedIp, presharedKey, completion = {}, handshakeTimeoutMs = 30000, handshakeIntervalMs = 1000 }) {
    let savedIdentity = false;
    try {
        const [rows] = await db.execute(
            'SELECT wireguard_ip, wireguard_public_key, wireguard_private_key FROM mikrotiks WHERE router_id=? LIMIT 1', [routerId]
        );
        if (!rows.length) throw new Error('Router registration is missing');
        const hasSaved = rows[0].wireguard_ip && rows[0].wireguard_public_key && rows[0].wireguard_private_key;
        if (!hasSaved) {
            await persistRouterWireGuard({ db, routerId, assignedIp, routerKeys, presharedKey });
            savedIdentity = true;
        } else {
            const [result] = await db.execute(`
                UPDATE mikrotiks SET setup_status='configuring', setup_completed_at=NULL,
                    wireguard_configured=0, updated_at=NOW() WHERE router_id=?
            `, [routerId]);
            if (!result?.affectedRows) throw new Error('Router setup state could not be changed to configuring');
        }
        const serverPeer = await wireguardService.addPeerToServer(routerId, routerKeys.publicKey, assignedIp);
        if (!serverPeer?.success || serverPeer.applied !== true) throw new Error(`Server WireGuard peer is not ready: ${serverPeer?.message || 'host did not confirm peer application'}`);
        const applied = await wireguardService.applyServerConfig();
        if (!applied?.success) throw new Error(`Server WireGuard apply failed: ${applied?.message || 'unknown error'}`);
        // Only configure the customer router after the dedicated host confirms
        // the server interface and this peer are in place.
        await ensureRouterWireGuard({
            conn, routerKeys, serverKeys, assignedIp, serverIp: wireguardService.serverIp,
            serverEndpoint: wireguardService.serverPublicIp, listenPort: wireguardService.listenPort
        });
        const serverStatus = await verifyFreshPeerHandshake({
            wireguardService, publicKey: routerKeys.publicKey,
            timeoutMs: handshakeTimeoutMs, intervalMs: handshakeIntervalMs
        });
        const [result] = await db.execute(`
            UPDATE mikrotiks SET setup_status='configured', setup_step=8, setup_completed_at=NOW(),
                wireguard_configured=1, status='online',
                latitude=COALESCE(?, latitude), longitude=COALESCE(?, longitude),
                location_name=COALESCE(?, location_name), location_id=COALESCE(?, location_id),
                model=COALESCE(?, model), firmware_version=COALESCE(?, firmware_version),
                serial_number=COALESCE(?, serial_number), updated_at=NOW()
            WHERE router_id=?
        `, [completion.latitude ?? null, completion.longitude ?? null,
            completion.locationName ?? null, completion.locationId ?? null,
            completion.model ?? null, completion.firmware ?? null, completion.serial ?? null, routerId]);
        if (!result?.affectedRows) throw new Error('Final setup state could not be saved');
        return { success: true, serverStatus };
    } catch (error) {
        try { await markQuickSetupFailed(db, routerId); } catch (stateError) {
            error.message += `; additionally failed to record incomplete setup state: ${stateError.message}`;
        }
        // Saved peer identity is kept for a safe retry; no RouterOS rollback is attempted.
        error.savedIdentity = savedIdentity;
        throw error;
    }
}

module.exports = {
    OWNER_PREFIX, ensureOwnedResource, ensureRouterWireGuard,
    loadOrCreateRouterKeys, persistRouterWireGuard, verifyFreshPeerHandshake,
    markQuickSetupFailed, provisionQuickSetup
};
