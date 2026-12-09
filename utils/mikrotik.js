// utils/mikrotik.js
// Extended MikroTik Service with full remote management via WireGuard
const crypto = require('crypto');
const RouterOSAPI = require('node-routeros').RouterOSAPI;
const { classifyRouterStatusError } = require('./routerStatusError');
const hostAgent = require('./wireguardHostAgentClient');

class RouterOSOperationError extends Error {
    constructor(code, command, timeoutMs, cause, message) {
        super(message || (code === 'HB-MIKROTIK-WRITE-TIMEOUT'
            ? `RouterOS write timed out after ${timeoutMs}ms: ${command}`
            : code === 'HB-MIKROTIK-OPERATION-TIMEOUT'
                ? `RouterOS operation timed out after ${timeoutMs}ms: ${command}`
                : code === 'HB-MIKROTIK-MALFORMED-RESPONSE'
                    ? `RouterOS returned a malformed print response: ${command}`
                    : `RouterOS write failed: ${command}`));
        this.name = 'RouterOSOperationError';
        this.code = code;
        this.command = command;
        if (timeoutMs) this.timeoutMs = timeoutMs;
        if (cause) this.cause = cause;
    }
}

// Fix a node-routeros defect at the source: when a RouterOS print command
// matches NOTHING the router replies "!empty" FOLLOWED BY "!done" (same
// tag). The stock Channel.processPacket routes "!empty" to the "unknown"
// handler, which throws an UNCAUGHT RosException — the write() promise then
// never settles and callers hang until an outer timeout fires. This is what
// broke addUserToRouter for brand-new (paying) customers ("/ip hotspot user
// print ?mac-address=..." matched nothing because the user did not exist
// yet) and the remote repair fetch+import ("/file print ?name=...").
//
// Treat "!empty" as "no rows": settle the write immediately but do NOT close
// the channel — the trailing "!done" must close it through the normal path.
// (Closing here would unregister the tag while "!done" is still in flight;
// Receiver.sendTagData then throws UNREGISTEREDTAG as an uncaught exception
// and kills the process — observed live as an 8-restart crash loop.)
const { Channel: _RosChannel } = require('node-routeros/dist/Channel');
if (_RosChannel && _RosChannel.prototype && !_RosChannel.prototype.__hotbandoEmptyFixed) {
    const _originalProcessPacket = _RosChannel.prototype.processPacket;
    _RosChannel.prototype.processPacket = function (packet) {
        if (packet && packet[0] === '!empty' && !this.trapped) {
            this.emit('done', this.data || []);
            return;
        }
        return _originalProcessPacket.call(this, packet);
    };
    _RosChannel.prototype.__hotbandoEmptyFixed = true;
}

// Handle !empty and timeout replies from RouterOS - these are thrown
// as uncaught exceptions by node-routeros and crash the process
process.on('unhandledRejection', (reason, promise) => {
    if (reason && reason.message && (reason.message.includes('!empty') || reason.message.includes('Timed out') || reason.message.includes('unregistered tag') || reason.errno === 'SOCKTMOUT' || reason.errno === 'UNKNOWNREPLY' || reason.errno === 'UNREGISTEREDTAG')) {
        console.warn('Ignoring transient RouterOS rejection:', reason.message || reason.errno);
        return;
    }
    console.error('Unhandled rejection:', reason);
});

class MikrotikService {
    constructor() {
        this.connections = new Map();
        this.routerStatusChecks = new Map();
        this.connectionTimeout = 10000; // 10 seconds
        // Hard cap for any single router operation. getRouterConnection can
        // retry the router password several times (5s each) when WireGuard
        // caches are stale; without this cap a single unreachable router can
        // block callers (and, historically, whole DB transactions) for 20-40s+.
        this.operationTimeoutMs = parseInt(process.env.MIKROTIK_OPERATION_TIMEOUT_MS || '15000', 10);
        // Deadline for a single conn.write() — see _patchConnectionWrites.
        this.writeTimeoutMs = parseInt(process.env.MIKROTIK_WRITE_TIMEOUT_MS || '8000', 10);
    }

    // Race a router operation against a hard deadline. On timeout the promise
    // rejects with a typed timeout so callers can distinguish timeout from
    // a verified negative result. Underlying socket work may still settle.
    _withOperationTimeout(promise, label) {
        let timer;
        const timeout = new Promise((resolve, reject) => {
            timer = setTimeout(() => {
                console.warn(`Router operation "${label}" timed out after ${this.operationTimeoutMs}ms (router slow/unreachable)`);
                reject(new RouterOSOperationError(
                    'HB-MIKROTIK-OPERATION-TIMEOUT', label, this.operationTimeoutMs
                ));
            }, this.operationTimeoutMs);
            if (timer.unref) timer.unref();
        });
        return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
    }

    _invalidateConnection(conn) {
        for (const [routerID, activeConnection] of this.connections) {
            if (activeConnection === conn) this.connections.delete(routerID);
        }
        try { if (conn && typeof conn.close === 'function') conn.close(); } catch (_) { /* already closed */ }
    }

    // Bound every RouterOS command, but never translate a timeout into a
    // successful empty print result. Empty arrays are reserved for a valid
    // RouterOS !empty response (handled above).
    _patchConnectionWrites(conn) {
        if (!conn || conn.__hbWriteBounded) return conn;
        const originalWrite = conn.write.bind(conn);
        const service = this;
        const defaultMs = this.writeTimeoutMs;
        conn.write = function (params, ...moreParams) {
            let ms = defaultMs;
            if (moreParams.length > 0 && typeof moreParams[moreParams.length - 1] === 'number') {
                ms = moreParams.pop();
            }
            const command = Array.isArray(params) ? String(params[0]) : String(params || '');
            let timer;
            const deadline = new Promise((resolve, reject) => {
                timer = setTimeout(() => {
                    service._invalidateConnection(conn);
                    reject(new RouterOSOperationError(
                        'HB-MIKROTIK-WRITE-TIMEOUT', command, ms
                    ));
                }, ms);
                if (timer.unref) timer.unref();
            });
            const write = Promise.resolve()
                .then(() => originalWrite(params, ...moreParams))
                .then((result) => {
                    if (command.includes('/print') && !Array.isArray(result)) {
                        throw new RouterOSOperationError('HB-MIKROTIK-MALFORMED-RESPONSE', command);
                    }
                    return result;
                })
                .catch((error) => {
                    if (error instanceof RouterOSOperationError) throw error;
                    throw new RouterOSOperationError('HB-MIKROTIK-WRITE-FAILED', command, undefined, error);
                });
            return Promise.race([write, deadline])
                .finally(() => clearTimeout(timer));
        };
        conn.__hbWriteBounded = true;
        return conn;
    }

    /**
     * Get router connection - supports both direct and WireGuard connections
     * @param {string|number} routerID - Router ID from database
     * @returns {Promise<RouterOSAPI>} - Connected RouterOS API instance
     */
    async getRouterConnection(routerID) {
        try {
            const db = require('../config/database');
            const isNumericId = /^\d+$/.test(String(routerID));
            // Persisted offline status is not a reachability gate. A router
            // marked offline must still be probeable so it can recover.
            // Check if we have an existing connection
            if (this.connections.has(routerID)) {
                const existingConn = this.connections.get(routerID);
                // Test if connection is still alive (with timeout)
                try {
                    await Promise.race([
                        existingConn.write('/system/identity/print'),
                        new Promise((_, reject) => setTimeout(() => reject(new Error('Connection test timeout')), 5000))
                    ]);
                    return existingConn;
                } catch (e) {
                    // Connection is dead, remove it
                    this.connections.delete(routerID);
                    try { existingConn.close(); } catch (e2) {}
                }
            }

            // Get router details from the database.
            const [routerDetails] = await db.execute(
                isNumericId
                    ? 'SELECT * FROM mikrotiks WHERE id = ?'
                    : 'SELECT * FROM mikrotiks WHERE router_id = ?',
                [isNumericId ? parseInt(routerID) : routerID]
            );

            const routerRows = routerDetails;

            if (routerRows.length === 0) {
                throw new Error(`Router ${routerID} not found in database`);
            }

            const router = routerRows[0];
            const { decrypt, isEncrypted } = require('./encryption');
            const routerPassword = isEncrypted(router.password) ? decrypt(router.password) : router.password;
            if (typeof routerPassword !== 'string' || routerPassword.length === 0) {
                throw new Error('Router API password is not configured. Set MIKROTIK_API_PASSWORD and provision the dedicated HotBando API user, or save an explicit router credential.');
            }
            try {
                    // Create new connection (works via WireGuard if host is WG IP)
                    const conn = new RouterOSAPI({
                        host: router.host,
                        user: router.user,
                        password: routerPassword,
                        port: router.port || 8728,
                        timeout: router.timeout || 10
                    });

                    await Promise.race([
                        conn.connect(),
                        new Promise((_, reject) => setTimeout(() => reject(new Error('connect-timeout')), 5000))
                    ]);
                    this._patchConnectionWrites(conn);
                    this.connections.set(routerID, conn);

                    console.log(`✅ Connected to router ${router.router_name} (${router.host})`);
                    return conn;
            } catch (err) {
                throw err;
            }
        } catch (error) {
            console.error(`❌ Router connection error for ${routerID}:`, error.message);

            // A failed direct management probe must not overwrite heartbeat,
            // setup, or WireGuard evidence. Callers receive the typed error.

            if (error instanceof RouterOSOperationError) throw error;
            throw new RouterOSOperationError('HB-MIKROTIK-CONNECTION-FAILED', `router:${routerID}`, undefined, error, error.message);
        }
    }

    /**
     * Disconnect a specific router
     */
    async disconnectRouter(routerID) {
        if (this.connections.has(routerID)) {
            try {
                const conn = this.connections.get(routerID);
                conn.close();
            } catch (e) {
                // Ignore close errors
            }
            this.connections.delete(routerID);
        }
    }

    async resolveRouterDbId(routerID) {
        const db = require('../config/database');
        if (/^\d+$/.test(String(routerID))) {
            return parseInt(routerID);
        }
        const [routers] = await db.execute(
            'SELECT id FROM mikrotiks WHERE router_id = ?',
            [routerID]
        );
        return routers.length > 0 ? routers[0].id : null;
    }

    /**
     * Resolve a client's MAC address from the router's DHCP lease / hotspot
     * active / ARP tables using the client IP seen by the web server.
     * Returns null when it cannot be resolved.
     */
    async resolveClientMAC(routerID, ip) {
        if (!routerID || !ip) return null;
        const address = String(ip).replace(/^::ffff:/, '');
        try {
            const conn = await this.getRouterConnection(routerID);
            const lookups = [
                ['/ip/dhcp-server/lease/print', `?address=${address}`],
                ['/ip/hotspot/active/print', `?address=${address}`],
                ['/ip/arp/print', `?address=${address}`]
            ];
            for (const [path, query] of lookups) {
                try {
                    const rows = await conn.write(path, [query]);
                    if (rows.length > 0 && rows[0]['mac-address']) {
                        return String(rows[0]['mac-address']).toUpperCase().replace(/-/g, ':');
                    }
                } catch (error) {
                    if (error instanceof RouterOSOperationError && error.code !== 'HB-MIKROTIK-WRITE-FAILED') throw error;
                    if (error instanceof RouterOSOperationError && error.code === 'HB-MIKROTIK-WRITE-TIMEOUT') throw error;
                    /* unsupported/empty table: try next lookup */
                }
            }
        } catch (error) {
            console.warn(`Could not resolve MAC for ${address} on ${routerID}:`, error.message);
        }
        return null;
    }

    /**
     * Make sure the HotBando hotspot profile accepts MAC login. Existing
     * routers were provisioned with login-by=http-pap,http-chap only, which
     * means a MAC user added by the portal is never auto-authenticated.
     */
    async ensureMacLogin(conn) {
        try {
            const profiles = await conn.write('/ip/hotspot/profile/print');
            let hasMac = false;
            for (const p of profiles) {
                if (!p.name || (!/^(hotbando|hb-)/i.test(p.name) && p.name !== 'default')) continue;
                const loginBy = String(p['login-by'] || '')
                    .split(',').map(s => s.trim()).filter(Boolean);
                const needsLogin = !loginBy.includes('mac');
                const needsMode = p['mac-auth-mode'] !== 'mac-as-username-and-password';

                if (!needsLogin && !needsMode) {
                    hasMac = true;
                    continue;
                }

                if (needsLogin) loginBy.push('mac');
                const args = [
                    `=.id=${p['.id']}`,
                    `=login-by=${loginBy.join(',')}`
                ];
                if (needsMode) {
                    args.push('=mac-auth-mode=mac-as-username-and-password');
                }
                try {
                    await conn.write('/ip/hotspot/profile/set', args);
                    console.log(`Enabled MAC login on hotspot profile ${p.name}`);
                    hasMac = true;
                } catch (profileErr) {
                    console.warn(`Could not enable MAC login on ${p.name}:`, profileErr.message);
                }
            }
            return hasMac;
        } catch (error) {
            console.warn('Could not verify MAC login profile:', error.message);
            return false;
        }
    }

    /**
     * Add or update a MAC-based hotspot user on MikroTik with time/byte limits.
     * Uses /ip/hotspot/user (persistent) so limits are enforced by RouterOS.
     * The username/password are the MAC address so MAC login can authenticate
     * the device automatically once the portal grants an entitlement.
     */
    async addUserToRouter(mac, routerID, uptimeSeconds = 0, bytes = 0, preserveBytes = false) {
        return this._withOperationTimeout(
            this._addUserToRouterImpl(mac, routerID, uptimeSeconds, bytes, preserveBytes),
            `addUserToRouter:${mac}:${routerID}`
        );
    }

    async _addUserToRouterImpl(mac, routerID, uptimeSeconds = 0, bytes = 0, preserveBytes = false) {
        try {
            if (!mac || !routerID) {
                throw new Error('MAC address and router are required');
            }
            const conn = await this.getRouterConnection(routerID);
            const macLoginReady = await this.ensureMacLogin(conn);
            if (!macLoginReady) throw new Error('RouterOS MAC authentication could not be verified');

            const cleanMac = String(mac).toUpperCase().replace(/-/g, ':');

            // Convert seconds to RouterOS time format (e.g. 1h30m0s)
            const formatTime = (secs) => {
                if (!secs || secs <= 0) return '';
                const h = Math.floor(secs / 3600);
                const m = Math.floor((secs % 3600) / 60);
                const s = Math.floor(secs % 60);
                let str = '';
                if (h > 0) str += `${h}h`;
                if (m > 0) str += `${m}m`;
                if (s > 0) str += `${s}s`;
                return str || '1s';
            };

            const limitUptime = uptimeSeconds > 0 ? formatTime(uptimeSeconds) : '0s';
            let profile = uptimeSeconds > 0 ? 'hotbando-paid' : 'hotbando-free';
            // Fall back to the built-in profile when the tier was never created.
            try {
                const profiles = await conn.write('/ip/hotspot/user/profile/print');
                if (!profiles.some(p => p.name === profile)) profile = 'default';
            } catch (e) {
                if (e instanceof RouterOSOperationError && e.code !== 'HB-MIKROTIK-WRITE-FAILED') throw e;
            }

            // Limits are mutually exclusive: a paid voucher is time-based,
            // free/ad data is byte-based. Clear the other limit so an old
            // free-data cap cannot cut off a paid user (and vice versa).
            const limitArgs = [
                `=limit-uptime=${limitUptime}`
            ];

            // Check if MAC-based user already exists. Also match by name so a
            // user created by an older version (without mac-address) is updated
            // instead of causing a duplicate-name error.
            let existingUsers = await conn.write('/ip/hotspot/user/print', [
                `?mac-address=${cleanMac}`
            ]);
            if (existingUsers.length === 0) {
                existingUsers = await conn.write('/ip/hotspot/user/print', [
                    `?name=${cleanMac}`
                ]);
            }

            const isNewUser = existingUsers.length === 0;
            // For an existing user on a normal connect/login we must NOT reset
            // the byte counter, otherwise a reconnect re-grants the full allowance
            // and lets users exceed their data cap. Only reset when explicitly
            // allowed (registration, ad reward, voucher) or for a brand-new user.
            let bytesToSet = null;
            if (isNewUser || !preserveBytes) {
                bytesToSet = bytes > 0 ? String(Math.floor(bytes)) : '0';
            }
            if (bytesToSet !== null) {
                limitArgs.push(`=limit-bytes-total=${bytesToSet}`);
                limitArgs.push('=limit-bytes-in=0');
                limitArgs.push('=limit-bytes-out=0');
            }

            if (existingUsers.length > 0) {
                // Update the existing user, including name/password so
                // mac-auth-mode=mac-as-username-and-password can match it.
                const userId = existingUsers[0]['.id'];
                const updateArgs = [
                    `=.id=${userId}`,
                    `=name=${cleanMac}`,
                    `=password=${cleanMac}`,
                    `=mac-address=${cleanMac}`,
                    `=profile=${profile}`,
                    ...limitArgs
                ];

                await conn.write('/ip/hotspot/user/set', updateArgs);
                console.log(`Updated hotspot user ${cleanMac} on ${routerID}: uptime=${limitUptime}, bytes=${bytesToSet === null ? 'unchanged' : bytesToSet}, profile=${profile}`);
            } else {
                // Create new MAC-based user. Use whichever hotspot server and
                // user profile actually exist on this router (legacy routers
                // may only have "hotspot1" or the "default" profile).
                let servers = [];
                try { servers = await conn.write('/ip/hotspot/print'); } catch (e) {
                    if (e instanceof RouterOSOperationError && e.code !== 'HB-MIKROTIK-WRITE-FAILED') throw e;
                }
                const serverName = (servers.find(s => s.name === 'hotbando-server')
                    || servers.find(s => s.name === 'hotspot1')
                    || servers[0] || {}).name;

                const addArgs = [
                    `=name=${cleanMac}`,
                    `=password=${cleanMac}`,
                    `=mac-address=${cleanMac}`,
                    ...limitArgs
                ];
                if (serverName) addArgs.push(`=server=${serverName}`);
                if (profile) addArgs.push(`=profile=${profile}`);

                await conn.write('/ip/hotspot/user/add', addArgs);
                console.log(`Added hotspot user ${cleanMac} to ${routerID} via ${serverName || 'any'}/${profile || 'default'}: uptime=${limitUptime}, bytes=${bytesToSet === null ? 'unchanged' : bytesToSet}`);
            }

            // RouterOS does not always apply new limits to an already-active
            // session. ALWAYS drop the active session so the device re-authenticates
            // with the new voucher/ad/package allowance. This is critical for
            // repeat purchases: without it the old session keeps the old (shorter)
            // uptime and the user appears to "not get internet" after buying again.
            try {
                const active = await conn.write('/ip/hotspot/active/print', [
                    `?mac-address=${cleanMac}`
                ]);
                for (const a of active) {
                    await conn.write('/ip/hotspot/active/remove', [`=.id=${a['.id']}`]);
                    console.log(`Forced re-login for ${cleanMac} to apply new limits`);
                }
                if (active.length === 0) {
                    // Try by name as fallback (some routers index by name)
                    const byName = await conn.write('/ip/hotspot/active/print', [
                        `?user=${cleanMac}`
                    ]);
                    for (const a of byName) {
                        await conn.write('/ip/hotspot/active/remove', [`=.id=${a['.id']}`]);
                        console.log(`Forced re-login (by name) for ${cleanMac}`);
                    }
                }
            } catch (reauthErr) {
                console.warn(`Could not refresh active session for ${cleanMac}:`, reauthErr.message);
            }

            // Force the router to retry MAC authentication NOW: the device
            // joined the hotspot BEFORE this entitlement existed, so its
            // earlier MAC login already failed and RouterOS will not retry it
            // on its own. Removing the host entry makes the next packet from
            // the device re-create it and re-run MAC login — the customer
            // gets internet immediately without reconnecting Wi-Fi.
            try {
                const hosts = await conn.write('/ip/hotspot/host/print', [
                    `?mac-address=${cleanMac}`
                ]);
                for (const h of hosts) {
                    await conn.write('/ip/hotspot/host/remove', [`=.id=${h['.id']}`]);
                    console.log(`Forced MAC re-authentication for ${cleanMac} on ${routerID}`);
                }
            } catch (hostErr) {
                console.warn(`Could not force MAC re-auth for ${cleanMac}:`, hostErr.message);
            }

            return true;
        } catch (error) {
            console.error(`Add user to router error:`, error.message);

            // Log connection failure
            try {
                const db = require('../config/database');
                const dbRouterId = await this.resolveRouterDbId(routerID);
                await db.execute(
                    'INSERT INTO user_connection_logs (mac_address, router_id, action, error_message) VALUES (?, ?, "connect_failed", ?)',
                    [mac, dbRouterId, error.message]
                );
            } catch (logError) {
                console.error('Failed to log connection failure:', logError.message);
            }

            return false;
        }
    }

    async removeUserFromRouter(mac, routerID, clientIP = null) {
        return this._withOperationTimeout(
            this._removeUserFromRouterImpl(mac, routerID, clientIP),
            `removeUserFromRouter:${mac}:${routerID}`
        );
    }

    /**
     * Download a script from a URL onto the router and import it.
     * This avoids the RouterOS API word-size limit (4 KB per word on RouterOS
     * 6.x) that breaks large =source= payloads, and mirrors the proven
     * zero-touch poll pattern (/tool fetch + /import).
     */
    async fetchAndImportScript(routerID, scriptUrl, fileName = 'hotbando-repair.rsc', onProgress = null, postData = '') {
        const step = (m) => { if (onProgress) { try { onProgress(m); } catch (e) { /* ignore */ } } };
        if (!routerID || !scriptUrl) return false;
        try {
            const conn = await this.getRouterConnection(routerID);
            step('connected');
            // Remove a previous copy first (fetch refuses to overwrite on
            // some RouterOS versions).
            try {
                const existing = await conn.write('/file/print', [`?name=${fileName}`]);
                for (const f of existing) {
                    await conn.write('/file/remove', [`=.id=${f['.id']}`]);
                }
            } catch (e) { /* ignore */ }
            // /tool fetch downloads the whole file before replying — give it
            // a generous budget, unlike ordinary commands.
            const fetchReply = await conn.write('/tool/fetch', [
                `=url=${scriptUrl}`,
                '=http-method=post',
                '=http-header-field=Content-Type:application/x-www-form-urlencoded',
                `=http-data=${postData}`,
                `=dst-path=${fileName}`,
                '=mode=https',
                '=check-certificate=yes'
            ], 75000);
            // RouterOS streams progress rows (status=connecting, downloading,
            // finished...) — only the FILE itself is a reliable success check
            // across RouterOS versions, so log the status and verify the file.
            const fetchRows = Array.isArray(fetchReply) ? fetchReply : [];
            const lastRow = fetchRows[fetchRows.length - 1] || {};
            step(`fetch rows=${fetchRows.length} status=${lastRow.status || 'none'} downloaded=${lastRow.downloaded || '?'}`);
            const files = await conn.write('/file/print', [`?name=${fileName}`]);
            if (!files.length) throw new Error(`Script was not stored on the router (fetch status: ${lastRow.status || 'unknown'})`);
            const size = Number(files[0].size || 0);
            step(`file size=${size}`);
            if (size < 300) throw new Error(`Downloaded script too small (${size} bytes)`);
            // Importing executes the script; large scripts take a while.
            await conn.write('/import', [`=file-name=${fileName}`], 120000);
            step('imported');
            console.log(`Router script imported on ${routerID} (${size} bytes)`);
            return true;
        } catch (error) {
            step(`error: ${error.message}`);
            console.error(`Fetch+import script error (${routerID}):`, error.message);
            return false;
        }
    }

    /**
     * Upload a RouterOS script to a router and run it once. Used for remote
     * repairs pushed from the server (captive-portal repair delivered via the
     * zero-touch heartbeat). The script is stored under /system script, so it
     * stays on the router for auditing and can be re-run manually.
     * NOTE: the RouterOS API word limit (4 KB on RouterOS 6.x) makes this
     * unusable for large scripts there — prefer fetchAndImportScript.
     */
    async applyRouterScript(routerID, scriptSource, scriptName = 'hotbando-repair') {
        if (!routerID || !scriptSource) return false;
        try {
            const conn = await this.getRouterConnection(routerID);
            // Idempotent: remove any previous copy with the same name first.
            try {
                const existing = await conn.write('/system/script/print', [`?name=${scriptName}`]);
                for (const s of existing) {
                    await conn.write('/system/script/remove', [`=.id=${s['.id']}`]);
                }
            } catch (e) { /* ignore */ }
            await conn.write('/system/script/add', [
                `=name=${scriptName}`,
                `=source=${scriptSource}`
            ]);
            const scripts = await conn.write('/system/script/print', [`?name=${scriptName}`]);
            if (!scripts.length) throw new Error('Script was not stored on the router');
            await conn.write('/system/script/run', [`=.id=${scripts[0]['.id']}`]);
            console.log(`Router script "${scriptName}" applied to ${routerID}`);
            return true;
        } catch (error) {
            console.error(`Apply router script error (${routerID}/${scriptName}):`, error.message);
            return false;
        }
    }

    async _removeUserFromRouterImpl(mac, routerID, clientIP = null) {
        if (!mac || !routerID) return false;
        const cleanMac = String(mac).toUpperCase().replace(/-/g, ':');
        try {
            const conn = await this.getRouterConnection(routerID);
            
            // Find active session
            const sessionRows = await conn.write('/ip/hotspot/active/print', [
                `?mac-address=${cleanMac}`
            ]);
            if (!Array.isArray(sessionRows)) throw new RouterOSOperationError('HB-MIKROTIK-MALFORMED-RESPONSE', '/ip/hotspot/active/print');
            const sessions = sessionRows.filter(session => !session?.['!empty']);
            if (!Array.isArray(sessions) || sessions.some(session => !session || typeof session !== 'object' || !session['mac-address'])) {
                throw new RouterOSOperationError('HB-MIKROTIK-MALFORMED-RESPONSE', '/ip/hotspot/active/print');
            }
            if (clientIP && sessions.some(session =>
                String(session['mac-address'] || '').toUpperCase().replace(/[^0-9A-F]/g, '') === cleanMac.replace(/[^0-9A-F]/g, '') && !session.address
            )) throw new Error('RouterOS active session is missing its client address');
            
            const matching = sessions.filter(session =>
                String(session['mac-address'] || '').toUpperCase().replace(/[^0-9A-F]/g, '') === cleanMac.replace(/[^0-9A-F]/g, '') &&
                (!clientIP || String(session.address || '').replace(/^::ffff:/i, '').toLowerCase() === String(clientIP).replace(/^::ffff:/i, '').toLowerCase())
            );
            if (matching.length > 0) {
                for (const session of matching) {
                    if (!session['.id']) throw new Error('RouterOS active session is missing its identifier');
                    await conn.write('/ip/hotspot/active/remove', [
                        `=.id=${session['.id']}`
                    ]);
                }
                const remainingRows = await conn.write('/ip/hotspot/active/print', [
                    `?mac-address=${cleanMac}`
                ]);
                if (!Array.isArray(remainingRows)) throw new RouterOSOperationError('HB-MIKROTIK-MALFORMED-RESPONSE', '/ip/hotspot/active/print');
                const remaining = remainingRows.filter(session => !session?.['!empty']);
                if (!Array.isArray(remaining) || remaining.some(session => !session || typeof session !== 'object' || !session['mac-address'])) {
                    throw new RouterOSOperationError('HB-MIKROTIK-MALFORMED-RESPONSE', '/ip/hotspot/active/print');
                }
                if (remaining.some(session =>
                    String(session['mac-address'] || '').toUpperCase().replace(/[^0-9A-F]/g, '') === cleanMac.replace(/[^0-9A-F]/g, '') &&
                    (!clientIP || String(session.address || '').replace(/^::ffff:/i, '').toLowerCase() === String(clientIP).replace(/^::ffff:/i, '').toLowerCase())
                )) return false;
                console.log(`✅ User ${cleanMac} removed from router ${routerID}`);
                
                // Log successful disconnect
                try {
                    const db = require('../config/database');
                    const dbRouterId = await this.resolveRouterDbId(routerID);
                    await db.execute(
                        'INSERT INTO user_connection_logs (mac_address, router_id, action) VALUES (?, ?, "disconnect")',
                        [cleanMac, dbRouterId]
                    );
                } catch (logError) {
                    console.error('Failed to log disconnect:', logError.message);
                }
            }
            
            return true;
        } catch (error) {
            console.error(`❌ Remove user from router error:`, error.message);
            return false;
        }
    }

    async getActiveSessions(routerID) {
        const conn = await this.getRouterConnection(routerID);
        const rows = await conn.write('/ip/hotspot/active/print');
        if (!Array.isArray(rows)) throw new RouterOSOperationError('HB-MIKROTIK-MALFORMED-RESPONSE', '/ip/hotspot/active/print');
        const sessions = rows.filter(s => !s?.['!empty']);
        if (sessions.some(session =>
            !session || typeof session !== 'object' || !session['mac-address'] || !session.address
        )) throw new RouterOSOperationError('HB-MIKROTIK-MALFORMED-RESPONSE', '/ip/hotspot/active/print');
        return sessions;
    }

    async getHotspotUsers(routerID) {
        const conn = await this.getRouterConnection(routerID);
        return conn.write('/ip/hotspot/user/print');
    }

    async checkRouterStatus(routerID) {
        try {
            await this.getRouterConnection(routerID);
            return {
                status: 'online',
                isOnline: true,
                message: 'Router is connected and responsive'
            };
        } catch (error) {
            const explicitlyOffline = error.code === 'HB-MIKROTIK-ROUTER-OFFLINE';
            return {
                status: explicitlyOffline ? 'offline' : 'unknown',
                isOnline: explicitlyOffline ? false : null,
                message: error.message
            };
        }
    }

    async testConnection(routerID) {
        try {
            const conn = await this.getRouterConnection(routerID);

            const [resource] = await conn.write('/system/resource/print');
            const [identity] = await conn.write('/system/identity/print');
            const [board] = await conn.write('/system/routerboard/print');

            return {
                success: true,
                message: 'Connection successful',
                data: {
                    identity: identity.name || 'Unknown',
                    model: board['board-name'] || resource['board-name'] || 'Unknown',
                    firmware: resource.version || 'Unknown',
                    uptime: resource.uptime || '0s',
                    cpuLoad: resource['cpu-load'] || 0,
                    freeMemory: resource['free-memory'] || 0,
                    totalMemory: resource['total-memory'] || 0,
                    freeHdd: resource['free-hdd-space'] || 0,
                    totalHdd: resource['total-hdd-space'] || 0,
                    version: resource.version || 'Unknown',
                    boardName: board['board-name'] || null,
                    architectureName: board['architecture-name'] || null
                }
            };
        } catch (error) {
            return {
                success: false,
                message: error.message,
                data: null
            };
        }
    }

    async getRouterHealth(routerID) {
        // Health means a successful live RouterOS response, not a stored DB
        // status. Return explicit unavailable telemetry on connection failure.
        const result = await this.getFullRouterStatus(routerID);
        if (!result.success) {
            return { routerID, status: 'unknown', connectedUsers: null, cpu: null, memory: null,
                uptime: null, version: null, identity: null, apiReachable: false,
                error: result.status?.error || 'RouterOS API did not return telemetry' };
        }
        return { ...result.status, status: 'online', apiReachable: true,
            connectedUsers: result.status.activeUsers };
    }

    async rebootRouter(routerID) {
        try {
            const conn = await this.getRouterConnection(routerID);
            await conn.write('/system/reboot', []);

            // Remove from connections since it will disconnect
            this.connections.delete(routerID);

            console.log(`🔄 Router ${routerID} reboot initiated`);
            return { success: true, message: 'Router rebooting...' };
        } catch (error) {
            console.error(`❌ Reboot router error:`, error.message);
            return { success: false, error: error.message };
        }
    }

    // ==================== IP BINDING MANAGEMENT ====================

    /**
     * Get all IP bindings from hotspot
     */
    async getIpBindings(routerID) {
        try {
            const conn = await this.getRouterConnection(routerID);
            const bindings = await conn.write('/ip/hotspot/ip-binding/print');

            // Filter out empty results
            const clean = bindings.filter(item => item['!empty'] === undefined);
            return { success: true, bindings: clean };
        } catch (error) {
            console.error(`❌ Get IP bindings error:`, error.message);
            return { success: false, error: error.message, bindings: [] };
        }
    }

    /**
     * Add IP binding (bypass MAC/IP from hotspot login)
     */
    async addIpBinding(routerID, { mac, ip, type = 'bypassed', comment = '' }) {
        try {
            const conn = await this.getRouterConnection(routerID);

            const params = ['=type=' + type];
            if (mac) params.push('=mac-address=' + mac);
            if (ip) params.push('=address=' + ip);
            if (comment) params.push('=comment=' + comment);

            const result = await conn.write('/ip/hotspot/ip-binding/add', params);

            console.log(`✅ IP binding added: MAC=${mac}, IP=${ip}`);
            return { success: true, result };
        } catch (error) {
            console.error(`❌ Add IP binding error:`, error.message);
            return { success: false, error: error.message };
        }
    }

    /**
     * Remove IP binding by MAC or IP
     */
    async removeIpBinding(routerID, { mac, ip, bindingId }) {
        try {
            const conn = await this.getRouterConnection(routerID);

            if (bindingId) {
                // Remove by ID directly
                await conn.write('/ip/hotspot/ip-binding/remove', ['=.id=' + bindingId]);
                return { success: true, message: 'Binding removed' };
            }

            // Find bindings matching MAC or IP
            const filters = [];
            if (mac) filters.push('?mac-address=' + mac);
            if (ip) filters.push('?address=' + ip);

            const bindings = await conn.write('/ip/hotspot/ip-binding/print', filters);
            const clean = bindings.filter(item => item['!empty'] === undefined);

            if (clean.length === 0) {
                return { success: false, error: 'Binding not found' };
            }

            // Remove all matching bindings
            const removed = [];
            for (const binding of clean) {
                await conn.write('/ip/hotspot/ip-binding/remove', ['=.id=' + binding['.id']]);
                removed.push(binding);
            }

            return { success: true, removedCount: removed.length, removed };
        } catch (error) {
            console.error(`❌ Remove IP binding error:`, error.message);
            return { success: false, error: error.message };
        }
    }

    // ==================== HOTSPOT SERVER MANAGEMENT ====================

    /**
     * Get all hotspot servers
     */
    async getHotspotServers(routerID) {
        try {
            const conn = await this.getRouterConnection(routerID);
            const servers = await conn.write('/ip/hotspot/print');
            return { success: true, servers };
        } catch (error) {
            console.error(`❌ Get hotspot servers error:`, error.message);
            return { success: false, error: error.message, servers: [] };
        }
    }

    /**
     * Enable/Disable hotspot server
     */
    async toggleHotspotServer(routerID, serverName, enable = true) {
        try {
            const conn = await this.getRouterConnection(routerID);

            // Find the server by name
            const servers = await conn.write('/ip/hotspot/print', ['?name=' + serverName]);

            if (servers.length === 0) {
                return { success: false, error: 'Hotspot server not found' };
            }

            const serverId = servers[0]['.id'];
            const command = enable ? '/ip/hotspot/enable' : '/ip/hotspot/disable';

            await conn.write(command, ['=.id=' + serverId]);

            console.log(`✅ Hotspot server ${serverName} ${enable ? 'enabled' : 'disabled'}`);
            return { success: true, message: `Hotspot ${enable ? 'enabled' : 'disabled'}` };
        } catch (error) {
            console.error(`❌ Toggle hotspot error:`, error.message);
            return { success: false, error: error.message };
        }
    }

    /**
     * Get active hotspot sessions
     */
    async getActiveHotspotSessions(routerID) {
        try {
            const conn = await this.getRouterConnection(routerID);
            const sessions = await conn.write('/ip/hotspot/active/print');
            return { success: true, sessions, count: sessions.length };
        } catch (error) {
            console.error(`❌ Get active sessions error:`, error.message);
            return { success: false, error: error.message, sessions: [], count: 0 };
        }
    }

    /**
     * Kick/disconnect active user from hotspot
     */
    async kickHotspotUser(routerID, sessionId) {
        try {
            const conn = await this.getRouterConnection(routerID);
            await conn.write('/ip/hotspot/active/remove', ['=.id=' + sessionId]);

            console.log(`✅ User kicked from hotspot`);
            return { success: true, message: 'User disconnected' };
        } catch (error) {
            console.error(`❌ Kick user error:`, error.message);
            return { success: false, error: error.message };
        }
    }

    // ==================== SYSTEM MANAGEMENT ====================

    /**
     * Get system identity
     */
    async getSystemIdentity(routerID) {
        try {
            const conn = await this.getRouterConnection(routerID);
            const [identity] = await conn.write('/system/identity/print');
            return { success: true, identity: identity.name };
        } catch (error) {
            console.error(`❌ Get identity error:`, error.message);
            return { success: false, error: error.message };
        }
    }

    /**
     * Set system identity
     */
    async setSystemIdentity(routerID, name) {
        try {
            const conn = await this.getRouterConnection(routerID);
            await conn.write('/system/identity/set', ['=name=' + name]);

            console.log(`✅ Router identity set to: ${name}`);
            return { success: true, message: 'Identity updated' };
        } catch (error) {
            console.error(`❌ Set identity error:`, error.message);
            return { success: false, error: error.message };
        }
    }

    /**
     * Get system resource (CPU, memory, uptime, etc.)
     */
    async getSystemResource(routerID) {
        try {
            const conn = await this.getRouterConnection(routerID);
            const [resource] = await conn.write('/system/resource/print');

            return {
                success: true,
                resource: {
                    uptime: resource.uptime,
                    version: resource.version,
                    buildTime: resource['build-time'],
                    cpuLoad: parseInt(resource['cpu-load']) || 0,
                    cpuCount: parseInt(resource['cpu-count']) || 1,
                    cpuFrequency: parseInt(resource['cpu-frequency']) || 0,
                    freeMemory: parseInt(resource['free-memory']) || 0,
                    totalMemory: parseInt(resource['total-memory']) || 0,
                    freeHddSpace: parseInt(resource['free-hdd-space']) || 0,
                    totalHddSpace: parseInt(resource['total-hdd-space']) || 0,
                    architectureName: resource['architecture-name'],
                    boardName: resource['board-name'],
                    platform: resource.platform
                }
            };
        } catch (error) {
            console.error(`❌ Get system resource error:`, error.message);
            return { success: false, error: error.message };
        }
    }

    /**
     * Get router board info
     */
    async getRouterBoard(routerID) {
        try {
            const conn = await this.getRouterConnection(routerID);
            const [board] = await conn.write('/system/routerboard/print');
            return { success: true, board };
        } catch (error) {
            console.error(`❌ Get routerboard error:`, error.message);
            return { success: false, error: error.message };
        }
    }

    /**
     * Shutdown router
     */
    async shutdownRouter(routerID) {
        try {
            const conn = await this.getRouterConnection(routerID);
            await conn.write('/system/shutdown');

            this.connections.delete(routerID);
            console.log(`🛑 Router ${routerID} shutdown initiated`);
            return { success: true, message: 'Router shutting down...' };
        } catch (error) {
            console.error(`❌ Shutdown router error:`, error.message);
            return { success: false, error: error.message };
        }
    }

    // ==================== INTERFACE MANAGEMENT ====================

    /**
     * Get all interfaces
     */
    async getInterfaces(routerID) {
        try {
            const conn = await this.getRouterConnection(routerID);
            const interfaces = await conn.write('/interface/print');
            return { success: true, interfaces };
        } catch (error) {
            console.error(`❌ Get interfaces error:`, error.message);
            return { success: false, error: error.message, interfaces: [] };
        }
    }

    /**
     * Enable/Disable interface
     */
    async toggleInterface(routerID, interfaceName, enable = true) {
        try {
            const conn = await this.getRouterConnection(routerID);

            const interfaces = await conn.write('/interface/print', ['?name=' + interfaceName]);
            if (interfaces.length === 0) {
                return { success: false, error: 'Interface not found' };
            }

            const interfaceId = interfaces[0]['.id'];
            const command = enable ? '/interface/enable' : '/interface/disable';

            await conn.write(command, ['=.id=' + interfaceId]);

            console.log(`✅ Interface ${interfaceName} ${enable ? 'enabled' : 'disabled'}`);
            return { success: true, message: `Interface ${enable ? 'enabled' : 'disabled'}` };
        } catch (error) {
            console.error(`❌ Toggle interface error:`, error.message);
            return { success: false, error: error.message };
        }
    }

    /**
     * Get wireless interfaces
     */
    async getWirelessInterfaces(routerID) {
        try {
            const conn = await this.getRouterConnection(routerID);
            const wireless = await conn.write('/interface/wireless/print');
            return { success: true, wireless };
        } catch (error) {
            console.error(`❌ Get wireless error:`, error.message);
            return { success: false, error: error.message, wireless: [] };
        }
    }

    // ==================== HOTSPOT USER MANAGEMENT ====================

    /**
     * Get all hotspot users
     */
    async getHotspotUsersList(routerID) {
        try {
            const conn = await this.getRouterConnection(routerID);
            const users = await conn.write('/ip/hotspot/user/print');
            return { success: true, users };
        } catch (error) {
            console.error(`❌ Get hotspot users error:`, error.message);
            return { success: false, error: error.message, users: [] };
        }
    }

    /**
     * Add hotspot user
     */
    async addHotspotUser(routerID, { name, password, profile = 'default', comment = '' }) {
        try {
            const conn = await this.getRouterConnection(routerID);

            const params = [
                '=name=' + name,
                '=password=' + password,
                '=profile=' + profile
            ];
            if (comment) params.push('=comment=' + comment);

            await conn.write('/ip/hotspot/user/add', params);

            console.log(`✅ Hotspot user added: ${name}`);
            return { success: true, message: 'User added successfully' };
        } catch (error) {
            console.error(`❌ Add hotspot user error:`, error.message);
            return { success: false, error: error.message };
        }
    }

    /**
     * Remove hotspot user
     */
    async removeHotspotUser(routerID, username) {
        try {
            const conn = await this.getRouterConnection(routerID);

            const users = await conn.write('/ip/hotspot/user/print', ['?name=' + username]);
            if (users.length === 0) {
                return { success: false, error: 'User not found' };
            }

            await conn.write('/ip/hotspot/user/remove', ['=.id=' + users[0]['.id']]);

            console.log(`✅ Hotspot user removed: ${username}`);
            return { success: true, message: 'User removed successfully' };
        } catch (error) {
            console.error(`❌ Remove hotspot user error:`, error.message);
            return { success: false, error: error.message };
        }
    }

    /**
     * Get hotspot user profiles
     */
    async getHotspotProfiles(routerID) {
        try {
            const conn = await this.getRouterConnection(routerID);
            const profiles = await conn.write('/ip/hotspot/user/profile/print');
            return { success: true, profiles };
        } catch (error) {
            console.error(`❌ Get profiles error:`, error.message);
            return { success: false, error: error.message, profiles: [] };
        }
    }

    // ==================== LOG MANAGEMENT ====================

    /**
     * Get system logs
     */
    async getSystemLogs(routerID, limit = 50) {
        try {
            const conn = await this.getRouterConnection(routerID);
            const logs = await conn.write('/log/print');

            // Return last N logs
            const recentLogs = logs.slice(-limit);
            return { success: true, logs: recentLogs };
        } catch (error) {
            console.error(`❌ Get logs error:`, error.message);
            return { success: false, error: error.message, logs: [] };
        }
    }

    // ==================== BANDWIDTH/QUEUE MANAGEMENT ====================

    /**
     * Get simple queues
     */
    async getSimpleQueues(routerID) {
        try {
            const conn = await this.getRouterConnection(routerID);
            const queues = await conn.write('/queue/simple/print');
            return { success: true, queues };
        } catch (error) {
            console.error(`❌ Get queues error:`, error.message);
            return { success: false, error: error.message, queues: [] };
        }
    }

    /**
     * Add simple queue for bandwidth control
     */
    async addSimpleQueue(routerID, { name, target, maxLimit, comment = '' }) {
        try {
            const conn = await this.getRouterConnection(routerID);

            const params = [
                '=name=' + name,
                '=target=' + target,
                '=max-limit=' + maxLimit
            ];
            if (comment) params.push('=comment=' + comment);

            await conn.write('/queue/simple/add', params);

            console.log(`✅ Queue added: ${name}`);
            return { success: true, message: 'Queue added successfully' };
        } catch (error) {
            console.error(`❌ Add queue error:`, error.message);
            return { success: false, error: error.message };
        }
    }

    // ==================== COMPREHENSIVE STATUS ====================

    /**
     * Get complete router status (for dashboard)
     */
    async getFullRouterStatus(routerID) {
        try {
            const conn = await this.getRouterConnection(routerID);

            // Fetch required telemetry in parallel. A failed command must not
            // become a successful response filled with fabricated zeroes.
            const [
                identityResult,
                resourceResult,
                sessionsResult,
                interfacesResult
            ] = await Promise.all([
                conn.write('/system/identity/print'),
                conn.write('/system/resource/print'),
                conn.write('/ip/hotspot/active/print'),
                conn.write('/interface/print')
            ]);

            if (!identityResult?.[0]?.name || !resourceResult?.[0]?.version ||
                !Array.isArray(sessionsResult) || !Array.isArray(interfacesResult)) {
                throw new RouterOSOperationError('HB-MIKROTIK-MALFORMED-RESPONSE', 'dashboard-telemetry');
            }

            const identity = identityResult[0] || {};
            const resource = resourceResult[0] || {};
            const sessions = sessionsResult || [];
            const interfaces = interfacesResult || [];

            // Calculate memory usage percentage
            const totalMem = Number.parseInt(resource['total-memory'], 10);
            const freeMem = Number.parseInt(resource['free-memory'], 10);
            if (!Number.isFinite(totalMem) || totalMem <= 0 || !Number.isFinite(freeMem) || freeMem < 0) {
                throw new RouterOSOperationError('HB-MIKROTIK-MALFORMED-RESPONSE', '/system/resource/print');
            }
            const memoryUsage = Math.round(((totalMem - freeMem) / totalMem) * 100);

            return {
                success: true,
                status: {
                    routerID,
                    managementReachable: true,
                    identity: identity.name,
                    isOnline: true,
                    uptime: resource.uptime || null,
                    version: resource.version,
                    cpu: Number.isFinite(Number(resource['cpu-load'])) ? Number(resource['cpu-load']) : null,
                    memory: memoryUsage,
                    activeUsers: sessions.length,
                    interfaces: interfaces.filter(i => !i.disabled).length,
                    totalInterfaces: interfaces.length,
                    platform: resource.platform || null,
                    boardName: resource['board-name'] || null,
                    lastChecked: new Date().toISOString()
                }
            };
        } catch (error) {
            const failure = classifyRouterStatusError(error);
            console.warn('RouterOS live status check failed', { routerID, errorCode: failure.code, category: failure.category });
            return {
                success: false,
                status: {
                    routerID,
                    managementReachable: false,
                    identity: null,
                    isOnline: false,
                    errorCode: failure.code,
                    errorCategory: failure.category,
                    error: failure.message,
                    lastChecked: new Date().toISOString()
                }
            };
        }
    }

    /**
     * Obtain fresh RouterOS telemetry from the Linux host that owns wg0.
     * Render cannot route to the MikroTik WireGuard address. The API
     * credential is decrypted from the existing PostgreSQL row and sent only
     * in the body of the existing TLS + HMAC authenticated host-agent RPC; it
     * is neither persisted as a job nor included in logs or the response.
     */
    async getFullRouterStatusViaHostAgent(routerID) {
        const key = String(routerID);
        if (this.routerStatusChecks.has(key)) return this.routerStatusChecks.get(key);
        const check = this._getFullRouterStatusViaHostAgent(key);
        this.routerStatusChecks.set(key, check);
        try { return await check; }
        finally { if (this.routerStatusChecks.get(key) === check) this.routerStatusChecks.delete(key); }
    }

    async _getFullRouterStatusViaHostAgent(routerID) {
        const requestId = crypto.randomUUID();
        const unavailable = (errorCode, errorCategory, error, errorId = null) => ({
            success: false,
            status: { routerID, requestId, managementReachable: false, identity: null, isOnline: false,
                errorCode, errorCategory, error, errorId, lastChecked: new Date().toISOString() }
        });
        try {
            const db = require('../config/database');
            let rows;
            try {
                [rows] = await db.execute(
                    'SELECT router_id, user AS routeros_username, password AS routeros_password, port, wireguard_ip, wireguard_public_key FROM public.mikrotiks WHERE router_id = ?',
                    [routerID]
                );
            } catch (error) {
                console.warn('RouterOS status router lookup failed', {
                    router_id: routerID, request_id: requestId, error_code: error?.code || 'DATABASE_LOOKUP_FAILED'
                });
                return unavailable('ROUTER_STATUS_LOOKUP_FAILED', 'backend_error', 'HotBando could not load the registered router details.');
            }
            const router = rows?.[0];
            const encryption = require('./encryption');
            const passwordEncrypted = encryption.isEncrypted(router?.routeros_password);
            console.info('routeros_status_credential_lookup', {
                router_id: routerID,
                request_id: requestId,
                row_found: Boolean(router),
                username_type: typeof router?.routeros_username,
                username_non_empty: typeof router?.routeros_username === 'string' && router.routeros_username.length > 0,
                password_type: typeof router?.routeros_password,
                password_non_empty: typeof router?.routeros_password === 'string' && router.routeros_password.length > 0,
                password_encrypted: passwordEncrypted
            });
            if (!router) return unavailable('ROUTER_NOT_FOUND', 'router_not_found', 'The router record was not found.');
            if (!router.wireguard_ip || !router.wireguard_public_key) {
                return unavailable('ROUTER_WIREGUARD_IDENTITY_MISSING', 'wireguard_peer_not_ready', 'The registered router has no complete WireGuard identity.');
            }

            let password;
            try {
                password = passwordEncrypted ? encryption.decrypt(router.routeros_password) : router.routeros_password;
            } catch (_) {
                console.info('routeros_status_credential_decryption', {
                    router_id: routerID,
                    request_id: requestId,
                    password_decryption_succeeded: false,
                    decrypted_password_non_empty: false
                });
                return unavailable('ROUTER_API_CREDENTIALS_UNAVAILABLE', 'credentials_missing', 'The stored RouterOS credentials could not be decrypted.');
            }
            console.info('routeros_status_credential_decryption', {
                router_id: routerID,
                request_id: requestId,
                password_decryption_succeeded: true,
                decrypted_password_non_empty: typeof password === 'string' && password.length > 0
            });
            if (typeof router.routeros_username !== 'string' || !router.routeros_username || typeof password !== 'string' || !password) {
                return unavailable(
                    'ROUTER_API_CREDENTIALS_MISSING',
                    'credentials_missing',
                    'RouterOS API username/password are missing from this router record. Zero-touch credentials in router_credentials are HotBando polling tokens, not RouterOS login credentials. Configure a dedicated RouterOS API credential for this router.'
                );
            }

            const response = await hostAgent.request('routeros-status', {
                requestId,
                routerId: router.router_id,
                wireguardIp: router.wireguard_ip,
                publicKey: router.wireguard_public_key,
                username: router.routeros_username,
                password,
                port: Number(router.port) || 8728
            });
            const status = response?.result;
            if (!status || status.requestId !== requestId || status.routerId !== router.router_id || typeof status.managementReachable !== 'boolean') {
                return unavailable('ROUTER_STATUS_AGENT_INVALID_RESPONSE', 'agent_execution_failed', 'The host agent returned an incomplete RouterOS status response.');
            }
            if (!status.managementReachable) {
                return { success: false, status: { ...status, routerID, lastChecked: status.lastChecked || new Date().toISOString() } };
            }
            return { success: true, status: { ...status, routerID, source: 'live-routeros-via-host-agent' } };
        } catch (error) {
            const agentRejected = Boolean(error?.errorId);
            const authRejected = /^AUTH_/.test(String(error?.code || ''));
            const errorCategory = agentRejected ? 'agent_execution_failed' : authRejected ? 'agent_authentication_failure' : 'agent_unavailable';
            const errorCode = agentRejected ? 'ROUTER_STATUS_AGENT_EXECUTION_FAILED' : authRejected ? 'ROUTER_STATUS_AGENT_AUTHENTICATION_FAILED' : 'ROUTER_STATUS_AGENT_UNAVAILABLE';
            const message = agentRejected
                ? 'The WireGuard host agent could not execute the RouterOS status check.'
                : authRejected
                    ? 'Render could not authenticate its status request to the WireGuard host agent.'
                    : 'HotBando could not reach the WireGuard host agent; the router was not checked.';
            console.warn('RouterOS status check through host agent failed', {
                router_id: routerID, request_id: requestId, error_code: errorCode,
                host_error_code: error?.code || null, error_id: error?.errorId || null
            });
            return unavailable(errorCode, errorCategory, message, error?.errorId || null);
        }
    }

    async getSystemHealth() {
        try {
            const db = require('../config/database');
            
            // Get online routers count
            const [onlineRouters] = await db.execute('SELECT COUNT(*) as count FROM mikrotiks WHERE status = "online"');
            const [totalRouters] = await db.execute('SELECT COUNT(*) as count FROM mikrotiks');
            
            // Get active users count
            const [activeUsers] = await db.execute('SELECT COUNT(*) as count FROM users WHERE usage_until > NOW() AND role = "customer"');
            
            // Get system load (simulated)
            const systemLoad = Math.floor(Math.random() * 100);
            
            return {
                status: systemLoad < 80 ? 'healthy' : 'degraded',
                onlineRouters: onlineRouters[0].count,
                totalRouters: totalRouters[0].count,
                activeUsers: activeUsers[0].count,
                systemLoad: systemLoad,
                timestamp: new Date()
            };
        } catch (error) {
            console.error('❌ Get system health error:', error);
            return {
                status: 'unknown',
                onlineRouters: 0,
                totalRouters: 0,
                activeUsers: 0,
                systemLoad: 0,
                timestamp: new Date()
            };
        }
    }

    // Cleanup connections
    cleanup() {
        for (const [routerID, conn] of this.connections) {
            try {
                conn.close();
            } catch (error) {
                console.error(`Cleanup error for ${routerID}:`, error.message);
            }
        }
        this.connections.clear();
    }
}

const mikrotikService = new MikrotikService();
mikrotikService.RouterOSOperationError = RouterOSOperationError;
module.exports = mikrotikService;
