/**
 * Router Zero-Touch Provisioning
 *
 * Two-phase flow so a layman just plugs in the router and the OWNER controls
 * when it goes live:
 *
 *   PHASE 1 — REGISTER (router phones home):
 *     Router boots, runs ONE bootstrap script. Server creates the router as
 *     PENDING (no WG peer yet, no real config) and returns a small "wait &
 *     poll" RouterOS script. The router now polls /provision/<id> periodically.
 *
 *   PHASE 2 — CONNECT (owner clicks a button from anywhere):
 *     Owner opens the admin panel in Dodoma, sees the PENDING router, clicks
 *     "Connect". Server adds the WG peer, marks the router CONFIGURING, and the
 *     next poll from the router downloads the FULL provisioning script and
 *     imports it → WG tunnel up → heartbeat → router shows ONLINE.
 *
 * After WG is up the server manages the router over the tunnel
 * (host = assigned WG IP), so it can be configured from anywhere in Tanzania,
 * not just from the LAN it sits on.
 */

const db = require('../config/database');
const wireguardService = require('./wireguard');
const logger = require('./logger');
const { encrypt } = require('./encryption');
const { resolveRouterIdentity, normalizeRouterId, routerIdFromSerial } = require('./routerIdentity');
const { getPublicBaseUrl } = require('./publicBaseUrl');

const ROUTER_REGISTRATION_SECRET = process.env.ROUTER_REGISTRATION_SECRET || '';
// Public UDP endpoint for WireGuard/RADIUS, not the customer-facing app URL.
// Render's HTTP hostname belongs in PUBLIC_BASE_URL and cannot receive UDP.
const SERVER_PUBLIC_HOST = process.env.SERVER_PUBLIC_HOST || process.env.SERVER_PUBLIC_IP || 'hotbandowifi.online';
const SERVER_PUBLIC_IS_IP = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(SERVER_PUBLIC_HOST);

function resolvePublicBaseUrl() {
    return getPublicBaseUrl();
}

const PUBLIC_BASE_URL = resolvePublicBaseUrl();
const RADIUS_SECRET = process.env.RADIUS_SECRET || '';
// No hardcoded fallbacks. When these are unset the generated script simply does
// not create the corresponding credentials (fail closed — never a weak default).
const MIKROTIK_API_PASSWORD = process.env.MIKROTIK_API_PASSWORD || '';
const HOTSPOT_ADMIN_PASSWORD = process.env.HOTSPOT_ADMIN_PASSWORD || '';
// RouterOS /radius expects an IP address, so prefer the numeric public IP.
const RADIUS_HOST = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(process.env.SERVER_PUBLIC_IP || '')
    ? process.env.SERVER_PUBLIC_IP
    : SERVER_PUBLIC_HOST;
const DEFAULT_SSID = process.env.DEFAULT_SSID || 'HotBando-Free-WiFi';
const HOTSPOT_IP = process.env.HOTSPOT_IP || '10.5.50.1';
const HOTSPOT_NET = process.env.HOTSPOT_SUBNET || '10.5.50.0/24';
const HOTSPOT_DNS = process.env.HOTSPOT_DNS || '8.8.8.8';

function sanitize(value) {
    const raw = String(value ?? '');
    if (/[\u0000-\u001f\u007f]/.test(raw)) {
        throw new Error('RouterOS string values must not contain control characters');
    }
    return raw
        .replace(/\\/g, '\\\\')
        .replace(/"/g, '\\"')
        .replace(/\$/g, '\\$');
}

/**
 * Normalise a subnet ("10.5.50.0", "10.5.50.0/24") to CIDR form.
 * HOTSPOT_SUBNET is commonly set without a prefix in .env.
 */
function normalizeCidr(value, fallback = '10.5.50.0/24') {
    const raw = String(value || '').trim();
    if (!raw) return fallback;
    return raw.includes('/') ? raw : `${raw}/24`;
}

/**
 * Resolve (and create if needed) the router record by serial number.
 * Returns { router, created }
 */
async function resolveRouter({ serial, identity, model, firmware, publicIp, routerId, locationId }) {
    if (!serial || !String(serial).trim()) {
        if (!routerId) throw new Error('A verified router serial number is required for registration');
        const existing = await resolveRouterIdentity({ routerId }, db);
        if (!existing.router) {
            throw new Error('A verified router serial number is required to create a router record');
        }
        return { router: existing.router, created: false };
    }
    // Check BOTH identifiers independently before any write. If they point at
    // different router records, resolveRouterIdentity throws a conflict and no
    // INSERT/UPDATE is attempted. Existing records are reused unchanged.
    const resolved = await resolveRouterIdentity({ routerId, serial }, db);
    let router = resolved.router;
    let created = false;

    if (!router) {
        // New records always use the stable physical serial identity. A
        // caller-supplied ID can resolve an existing legacy row above, but it
        // can never create a random-ID-only router record.
        normalizeRouterId(routerId);
        const id = routerIdFromSerial(serial);
        const name = identity || `HotBando ${id}`;
        const [result] = await db.execute(
            `INSERT INTO mikrotiks
                (router_id, router_name, host, port, \`user\`, password, ssid, status, setup_status, setup_step,
                 serial_number, model, firmware_version, location_id)
             VALUES (?, ?, '', 8728, 'admin', ?, ?, 'offline', 'pending', 1, ?, ?, ?, ?)`,
            [id, name, encrypt('admin'), DEFAULT_SSID, serial || null, model || null, firmware || null, locationId || null]
        );
        const [rows] = await db.execute('SELECT * FROM mikrotiks WHERE id = ?', [result.insertId]);
        router = rows[0] || null;
        created = true;
    }

    return { router, created };
}

/**
 * PHASE 1 — Register a router as PENDING.
 * Assigns WG IP + keys (reserved for later), returns a light "wait & poll"
 * RouterOS script. Does NOT add the WG peer to the server yet.
 */
async function registerRouter(payload = {}) {
    const { serial, identity, model, firmware, publicIp, routerId, locationId, ssid } = payload;

    if (!serial || !String(serial).trim()) {
        throw new Error('A verified physical serial_number is required');
    }

    const { router, created } = await resolveRouter({ serial, identity, model, firmware, publicIp, routerId, locationId });
    const routerID = router.router_id;

    // Ensure WireGuard keys + IP assigned (idempotent)
    if (!router.wireguard_public_key || !router.wireguard_private_key) {
        const keypair = wireguardService.generateKeyPair();
        const presharedKey = wireguardService.generatePresharedKey();

        if (!router.wireguard_ip) {
            const assignedIp = await wireguardService.getNextAvailableIp();
            await wireguardService.saveRouterWireGuard(routerID, assignedIp, keypair.publicKey, keypair.privateKey, presharedKey);
        } else {
            await db.execute(
                `UPDATE mikrotiks SET wireguard_public_key = ?, wireguard_private_key = ?, wireguard_preshared_key = ?, wireguard_configured = 1 WHERE router_id = ?`,
                [keypair.publicKey, keypair.privateKey, presharedKey, routerID]
            );
        }
    }

    const [rows] = await db.execute('SELECT * FROM mikrotiks WHERE router_id = ?', [routerID]);
    const current = rows[0];

    // Keep PENDING — not part of the live tunnel yet
    await db.execute(
        `UPDATE mikrotiks SET status = 'offline', setup_status = 'pending', setup_step = 1,
            ssid = COALESCE(?, ssid), last_seen = NOW()
         WHERE router_id = ?`,
        [ssid || null, routerID]
    );

    const waitScript = generateWaitScript({
        routerID,
        routerName: current.router_name || routerID,
        assignedIp: current.wireguard_ip
    });

    return {
        router: current,
        assignedIp: current.wireguard_ip,
        serverPublicIp: SERVER_PUBLIC_HOST,
        wgPort: wireguardService.listenPort,
        wgNetwork: wireguardService.networkCidr,
        ssid: ssid || current.ssid || DEFAULT_SSID,
        script: waitScript,
        pending: true,
        created
    };
}

/**
 * PHASE 2 — Connect/approve a PENDING router.
 * Owner clicked CONNECT: adds the WG peer on the server, marks the router
 * CONFIGURING so the next poll (2–5 min) downloads the full script.
 */
async function connectRouter(routerID, payload = {}) {
    const { ssid } = payload;

    const [rows] = await db.execute('SELECT * FROM mikrotiks WHERE router_id = ?', [routerID]);
    if (!rows.length) throw new Error('Router not found');
    const router = rows[0];

    // Defense in depth: only a router still awaiting owner approval may be
    // connected. Registration never sets a state other than 'pending', and
    // this guards against any future caller bypassing the admin route.
    const approvable = router.setup_status === 'pending' || router.setup_status === 'configuring';
    if (!approvable) {
        throw new Error(`Router is not awaiting approval (setup_status=${router.setup_status || 'unknown'})`);
    }

    if (!router.wireguard_public_key || !router.wireguard_private_key || !router.wireguard_ip) {
        const keypair = wireguardService.generateKeyPair();
        const presharedKey = wireguardService.generatePresharedKey();
        const assignedIp = router.wireguard_ip || await wireguardService.getNextAvailableIp();
        await wireguardService.saveRouterWireGuard(routerID, assignedIp, keypair.publicKey, keypair.privateKey, presharedKey);
    }

    const [fresh] = await db.execute('SELECT * FROM mikrotiks WHERE router_id = ?', [routerID]);
    const current = fresh[0];
    const assignedIp = current.wireguard_ip;

    // Add WG peer to the server + apply tunnel config
    const peerResult = await wireguardService.addPeerToServer(routerID, current.wireguard_public_key, assignedIp);
    if (!peerResult.success) {
        logger.error('connectRouter: addPeerToServer failed:', peerResult.message);
        throw new Error('Failed to add WireGuard peer: ' + (peerResult.message || 'unknown'));
    }

    // Set management host = WG IP (tunnel management, configurable from anywhere)
    // status uses the ENUM (offline until the router heartbeats ONLINE once configured)
    // wireguard_configured = 1 marks the router APPROVED: it makes the row
    // eligible for syncPeerFilesFromDb() so the peer descriptor survives
    // restarts/re-syncs instead of being reaped as "never configured".
    await db.execute(
        `UPDATE mikrotiks SET host = ?, status = 'offline', setup_status = 'configuring', setup_step = 2,
            wireguard_configured = 1, last_seen = NOW(), ssid = COALESCE(?, ssid)
         WHERE router_id = ?`,
        [assignedIp, ssid || null, routerID]
    );

    const [final] = await db.execute('SELECT * FROM mikrotiks WHERE router_id = ?', [routerID]);
    const result = final[0];

    return {
        router: result,
        routerId: routerID,
        assignedIp,
        wireguardIp: assignedIp,
        serverPublicKey: wireguardService.ensureServerKeys().publicKey,
        serverPublicIp: SERVER_PUBLIC_HOST,
        wgPort: wireguardService.listenPort,
        wgNetwork: wireguardService.networkCidr,
        status: 'configuring',
        script: generateProvisionScript({
            router: result,
            routerID,
            assignedIp,
            wireguard: {
                routerPublicKey: current.wireguard_public_key,
                routerPrivateKey: current.wireguard_private_key,
                serverPublicKey: wireguardService.ensureServerKeys().publicKey,
                presharedKey: current.wireguard_preshared_key
            }
        })
    };
}

/**
 * One-touch site bootstrap: dynamic version of
 * freeradius/mikrotik-zero-touch.ready.rsc with the CURRENT server
 * IP/port/secret baked in. Admin copies it (or sends via WhatsApp);
 * the site person pastes once into WebFig Terminal on the fresh router.
 * Everything after that is automatic (register → Connect → provision).
 */
function generateBootstrapScript() {
    if (!ROUTER_REGISTRATION_SECRET) throw new Error('ROUTER_REGISTRATION_SECRET must be set before generating a router bootstrap script');
    return `# ============================================================================
# HotBando Zero-Touch Bootstrap — paste ONCE into WebFig Terminal
# (http://192.168.88.1 on a fresh router with internet on its WAN)
# Server: ${PUBLIC_BASE_URL}
# After this import everything is automatic: register → owner Connect → full config.
# ============================================================================

# ============================================================================
# CHECK COMPATIBILITY AND CLEAN ONLY TEMPORARY HOTBANDO FILES
# ============================================================================
:local hbRouterOsVersion [/system resource get version]
:if ([:pick $hbRouterOsVersion 0 1] != "7") do={ :error "HotBando provisioning requires RouterOS 7 or newer; no configuration was changed" }
:put "=== Checking RouterOS and cleaning temporary HotBando files ==="
:do { /file remove [find name="hotbando-provision.rsc"] } on-error={}
:do { /file remove [find name="hb-provision.rsc"] } on-error={}
:local hbOldPoll [/system scheduler find where name="hotbando-poll"]
:if ([:len $hbOldPoll] > 1) do={ :error "Multiple hotbando-poll schedulers exist; no configuration was changed" }
:if ([:len $hbOldPoll] = 1 and [/system scheduler get $hbOldPoll comment] != "HotBando poll for approval") do={ :error "hotbando-poll exists without verified HotBando ownership" }
:local hbOldHeartbeat [/system scheduler find where name="hotbando-heartbeat"]
:if ([:len $hbOldHeartbeat] > 1) do={ :error "Multiple hotbando-heartbeat schedulers exist; no configuration was changed" }
:if ([:len $hbOldHeartbeat] = 1 and [/system scheduler get $hbOldHeartbeat comment] != "HotBando heartbeat") do={ :error "hotbando-heartbeat exists without verified HotBando ownership" }
:do { /system scheduler remove [find name="hotbando-poll" comment="HotBando poll for approval"] } on-error={}
:do { /system scheduler remove [find name="hotbando-heartbeat" comment="HotBando heartbeat"] } on-error={}
:put "=== Temporary files cleaned; existing router configuration preserved ==="

# --- Step 1: Gather router info (with fallbacks for CHR/emulators) ---
:global hotbandoBaseUrl "${PUBLIC_BASE_URL}"
:global hotbandoSecret "${sanitize(ROUTER_REGISTRATION_SECRET)}"

# Serial number: try routerboard first, fall back to identity + clock
:global hbSerial ""
:do {
    :set hbSerial [/system routerboard get serial-number]
} on-error={
    :put "WARN: could not read serial-number, using fallback"
}
:if ([:len $hbSerial] = 0) do={
    :set hbSerial ("CHR-" . [/system clock get date] . "-" . [/system clock get time])
}

# Identity
:global hbIdentity ""
:do {
    :set hbIdentity [/system identity get name]
} on-error={
    :set hbIdentity "MikroTik"
}

# Model
:global hbModel ""
:do {
    :set hbModel [/system resource get board-name]
} on-error={
    :set hbModel "unknown"
}

# Firmware
:global hbFirmware ""
:do {
    :set hbFirmware [/system resource get version]
} on-error={
    :set hbFirmware "unknown"
}

# Normalize serial for URL (remove spaces/special chars)
:global hbSerialClean $hbSerial
:do {
    :set hbSerialClean [:tostr $hbSerial]
} on-error={}

:put "============================================="
:put "HotBando Zero-Touch Setup"
:put ("Serial: " . $hbSerial)
:put ("Identity: " . $hbIdentity)
:put ("Model: " . $hbModel)
:put ("Firmware: " . $hbFirmware)
:put "============================================="

# --- Step 2: Download provisioning script (HTTPS only, certificate verified) ---
# auto_connect is intentionally NOT sent: registration always stays PENDING and
# only an authenticated owner action can approve/connect the router.
:global hbSecretEncoded [:convert $hotbandoSecret to=url]
:global hbSerialEncoded [:convert $hbSerialClean to=url]
:global hbIdentityEncoded [:convert $hbIdentity to=url]
:global hbModelEncoded [:convert $hbModel to=url]
:global hbFirmwareEncoded [:convert $hbFirmware to=url]
:global hbRegUrl "${PUBLIC_BASE_URL}/api/zero-touch/register"
:global hbRegData ("secret=" . $hbSecretEncoded . "&serial=" . $hbSerialEncoded . "&identity=" . $hbIdentityEncoded . "&model=" . $hbModelEncoded . "&firmware=" . $hbFirmwareEncoded)

# Use :global for variables modified across blocks (avoids scoping issues)
:global dlOk false

# Remove any stale copy first so a failed/old download can never be imported.
:do { /file remove [find name="universal-bootstrap.rsc"] } on-error={}

:for i from=1 to=3 do={
    # Clear the destination before every attempt (no partial file survives)
    :do { /file remove [find name="universal-bootstrap.rsc"] } on-error={}
    :put ("Attempt " . $i . " of 3 (HTTPS, certificate verified)...")
    :do {
        /tool fetch url=$hbRegUrl http-method=post http-header-field="Content-Type:application/x-www-form-urlencoded" http-data=$hbRegData dst-path="universal-bootstrap.rsc" mode=https check-certificate=yes
    } on-error={
        :put "  fetch failed, retrying..."
    }
    :delay 3
    :local gotSize 0
    :do { :set gotSize [/file get [/file find name="universal-bootstrap.rsc"] size] } on-error={}
    :if ($gotSize > 100) do={
        :set dlOk true
        :put "Download successful!"
    }
}

:if (!$dlOk) do={
    :do { /file remove [find name="universal-bootstrap.rsc"] } on-error={}
    :put "============================================="
    :put "ERROR: could not download provisioning script over HTTPS!"
    :put "Check internet on the router (ping 8.8.8.8)."
    :put "Check the server certificate, host and secret."
    :put "============================================="
    :error "HotBando phone-home failed"
}

# --- Step 3: Verify downloaded file ---
:global fileSize 0
:do {
    :set fileSize [/file get [/file find name="universal-bootstrap.rsc"] size]
} on-error={
    :put "WARN: could not read file size"
}
:put ("Downloaded file size: " . $fileSize . " bytes")

:if ($fileSize < 100) do={
    :put "ERROR: downloaded file is too small (corrupt?)"
    :error "HotBando phone-home failed"
}

# --- Step 4: Apply configuration ---
    :put "Applying HotBando registration and polling script..."
:do {
    /import file-name="universal-bootstrap.rsc"
    :put "Registration and polling script imported; full setup awaits owner approval."
} on-error={
    :put "ERROR: failed to import provisioning script!"
    :put "Check /file print and /log print for details."
    :error "HotBando import failed"
}

# --- Step 5: Verification (auto-check everything) ---
:put "--- Auto-Verifying configuration ---"
:put "/interface wireguard:"
/interface wireguard print detail where name="wg-hotbando"
:put "/ip address on tunnel:"
/ip address print where interface="wg-hotbando"
:put "/heartbeat scheduler:"
/system scheduler print where name="hotbando-heartbeat"
:put "/poll scheduler:"
/system scheduler print where name="hotbando-poll"
:put "/ping server:"
/ping ${SERVER_PUBLIC_HOST} count=3

# --- Step 6: Cleanup ---
:do { /file remove "universal-bootstrap.rsc" } on-error={}

:put "============================================="
:put "Router registration script installed. Router remains PENDING until the owner connects it."
:put "Online status requires full configuration, a fresh WireGuard handshake, and server heartbeat."
:put "============================================="
`;
}
function generateWaitScript({ routerID, routerName, assignedIp }) {
    return `
# ============================================================================
# HotBando Router — REGISTERED, awaiting CONNECT approval
# Router: ${routerID}  — ${sanitize(routerName)}
# Reserved WireGuard IP: ${assignedIp}
# The owner must click CONNECT in the HotBando panel. This router will poll
# every 2 minutes and pull + apply the full config automatically.
# ============================================================================

:global hbRouterId "${sanitize(routerID)}"
:global hbEncodedSecret [:convert "${sanitize(ROUTER_REGISTRATION_SECRET)}" to=url]
:global hbPollUrl ("${PUBLIC_BASE_URL}/api/zero-touch/provision/" . $hbRouterId)
:global hbPollData ("secret=" . $hbEncodedSecret)

:put ("HotBando registered: " . $hbRouterId . " — waiting for CONNECT approval")

:local hbWaitPoll [/system scheduler find where name="hotbando-poll"]
:if ([:len $hbWaitPoll] > 1) do={ :error "Multiple hotbando-poll schedulers exist" }
:if ([:len $hbWaitPoll] = 1 and [/system scheduler get $hbWaitPoll comment] != "HotBando poll for approval") do={ :error "hotbando-poll exists without verified HotBando ownership" }
:local hbWaitHeartbeat [/system scheduler find where name="hotbando-heartbeat"]
:if ([:len $hbWaitHeartbeat] > 1) do={ :error "Multiple hotbando-heartbeat schedulers exist" }
:if ([:len $hbWaitHeartbeat] = 1 and [/system scheduler get $hbWaitHeartbeat comment] != "HotBando heartbeat") do={ :error "hotbando-heartbeat exists without verified HotBando ownership" }
:do { /system scheduler remove [find name="hotbando-poll" comment="HotBando poll for approval"] } on-error={}
/system scheduler add name="hotbando-poll" interval=2m start-time=startup on-event={
  :local tmp "hb-latest.rsc"
  :do { /file remove $tmp } on-error={}
  :do { /tool fetch url=$hbPollUrl http-method=post http-header-field="Content-Type:application/x-www-form-urlencoded" http-data=$hbPollData dst-path=$tmp mode=https check-certificate=yes } on-error={
    :do { /file remove [find name=$tmp] } on-error={}
    :log warning "HotBando poll fetch failed"
  }
  :delay 3
  :local size 0
  :do { :set size [/file get [/file find name=$tmp] size] } on-error={}
  :if ($size > 300) do={
    :put "HotBando: pulling approved configuration (${routerID})"
    :log info ("HotBando pulling approved configuration for " . $hbRouterId)
    :do { /import file-name=$tmp } on-error={
      :log warning "HotBando import failed"
    }
    :delay 2
    :do { /file remove $tmp } on-error={}
  }
} comment="HotBando poll for approval"

# Also keep a heartbeat-style ping so the panel can see the router attempted
:do { /system scheduler remove [find name="hotbando-heartbeat" comment="HotBando heartbeat"] } on-error={}
/system scheduler add name="hotbando-heartbeat" interval=2m start-time=startup on-event={
  :local hbHeartbeatSecret [:convert "${sanitize(ROUTER_REGISTRATION_SECRET)}" to=url]
  :local hbHeartbeatRouter [:convert "${sanitize(routerID)}" to=url]
  :do { /tool fetch url="${PUBLIC_BASE_URL}/api/zero-touch/heartbeat" http-method=post http-header-field="Content-Type:application/x-www-form-urlencoded" http-data=("secret=" . $hbHeartbeatSecret . "&router_id=" . $hbHeartbeatRouter) mode=https keep-result=no check-certificate=yes } on-error={}
} comment="HotBando heartbeat"

:put "Polling for approval every 2 minutes..."
`;
}

/**
 * Provision a router end-to-end and return the generated RouterOS script.
 * (Used when serving the FULL config to an approved router.)
 */
async function provisionRouter(payload = {}) {
    const {
        serial, identity, model, firmware, publicIp, routerId, locationId, ssid
    } = payload;

    if (!serial && !routerId) {
        throw new Error('serial_number or router_id is required');
    }

    const { router } = await resolveRouter({ serial, identity, model, firmware, publicIp, routerId, locationId });
    const routerID = router.router_id;

    // PENDING routers only get the wait script; approved routers get full config
    if (router.setup_status === 'pending') {
        const waitScript = generateWaitScript({
            routerID,
            routerName: router.router_name || routerID,
            assignedIp: router.wireguard_ip
        });
        return { router, assignedIp: router.wireguard_ip, script: waitScript, pending: true };
    }

    const [rows] = await db.execute('SELECT * FROM mikrotiks WHERE router_id = ?', [routerID]);
    const current = rows[0];
    if (!current) throw new Error('Router not found after resolve');

    const assignedIp = current.wireguard_ip || await wireguardService.getNextAvailableIp();

    const serverKeys = wireguardService.ensureServerKeys();

    // Ensure the WG peer is present on the server (re-applying configs can re-trigger)
    await wireguardService.addPeerToServer(routerID, current.wireguard_public_key, assignedIp);

    await db.execute(
        `UPDATE mikrotiks SET host = ?, status = 'offline', setup_status = 'configuring', setup_step = 3,
            setup_completed_at = NULL, wireguard_configured = 1, ssid = COALESCE(?, ssid)
         WHERE router_id = ?`,
        [assignedIp, ssid || null, routerID]
    );

    const script = generateProvisionScript({
        router: current,
        routerID,
        assignedIp,
        wireguard: {
            routerPublicKey: current.wireguard_public_key,
            routerPrivateKey: current.wireguard_private_key,
            serverPublicKey: serverKeys.publicKey,
            presharedKey: current.wireguard_preshared_key
        }
    });

    return {
        router: current,
        assignedIp,
        serverPublicKey: serverKeys.publicKey,
        serverPublicIp: SERVER_PUBLIC_HOST,
        wgPort: wireguardService.listenPort,
        wgNetwork: wireguardService.networkCidr,
        radiusSecret: RADIUS_SECRET,
        ssid: ssid || current.ssid || DEFAULT_SSID,
        script,
        created: false
    };
}

function serverWalledGardenRules() {
    const rules = [];

    // Allow the portal hostname(s). Captive clients may reach the portal via
    // the configured host or the www alias. These are HTTP-level rules, so they
    // belong in /ip hotspot walled-garden (dst-address is read-only there).
    if (!SERVER_PUBLIC_IS_IP) {
        rules.push(`/ip hotspot walled-garden add action=allow dst-host="${SERVER_PUBLIC_HOST}" comment="HotBando server"`);
        if (!/^www\./i.test(SERVER_PUBLIC_HOST)) {
            rules.push(`/ip hotspot walled-garden add action=allow dst-host="www.${SERVER_PUBLIC_HOST}" comment="HotBando server (www)"`);
        }
        const appHost = (() => {
            try { return new URL(PUBLIC_BASE_URL).hostname; } catch (e) { return ''; }
        })();
        if (appHost && appHost !== SERVER_PUBLIC_HOST && !/^www\./i.test(appHost)) {
            rules.push(`/ip hotspot walled-garden add action=allow dst-host="${appHost}" comment="HotBando portal"`);
            rules.push(`/ip hotspot walled-garden add action=allow dst-host="www.${appHost}" comment="HotBando portal (www)"`);
        }
    }

    // IP-level rules must use the separate menu, where the action is accept.
    const serverIp = process.env.SERVER_PUBLIC_IP || SERVER_PUBLIC_HOST;
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(serverIp)) {
        rules.push(`/ip hotspot walled-garden ip add action=accept dst-address=${serverIp} comment="HotBando server IP"`);
    }

    return rules.join('\n');
}

/**
 * Build the full RouterOS provisioning script from the bootstrap template.
 */
function generateProvisionScript({ router, routerID, assignedIp, wireguard }) {
    const serverKeys = wireguardService.ensureServerKeys();
    const ssid = router.ssid || DEFAULT_SSID;
    const hotspotCidr = normalizeCidr(HOTSPOT_NET);
    const [hotspotNetBase, hotspotPrefixLen = '24'] = hotspotCidr.split('/');
    // First 3 octets for pool ranges (e.g., 10.5.50 from 10.5.50.0)
    const hotspotNetPrefix = hotspotNetBase.replace(/\.\d+$/, '');

    return `
# ============================================================================
# HotBando Router Auto-Provisioning Script  (generated by server)
# Router: ${routerID}  — ${router.router_name}
# WireGuard IP: ${assignedIp}
# Do NOT edit manually. Generated at: ${new Date().toISOString()}
# ============================================================================

# The full HotBando tunnel depends on RouterOS WireGuard, available in v7+.
:local hbRouterOsVersion [/system resource get version]
:if ([:pick $hbRouterOsVersion 0 1] != "7") do={ :error "HotBando provisioning requires RouterOS 7 or newer; no configuration was changed" }

# HotBando does not guess or overwrite operator WAN addressing. Stop before
# changing the router unless an IPv4 default route exists and is active.
# Configure WAN addressing/routing first; HotBando never guesses WAN values.
:local hbDefaultRoutes [/ip route find where dst-address="0.0.0.0/0"]
:if ([:len $hbDefaultRoutes] = 0) do={ :error "HotBando setup requires an existing WAN/default route" }
:local hbActiveDefaultRoutes [/ip route find where dst-address="0.0.0.0/0" and disabled=no and active=yes]
:if ([:len $hbActiveDefaultRoutes] = 0) do={ :error "HotBando setup requires an active WAN/default route" }

# Preflight conflicts before the first configuration change. Existing
# operator-owned bridge members, addresses, or same-name RouterOS resources
# are left intact and require an explicit owner decision.
:local hbExistingBridge [/interface bridge find where name="bridge-hotbando"]
:if ([:len $hbExistingBridge] > 1) do={ :error "Multiple bridge-hotbando resources exist" }
:if ([:len $hbExistingBridge] > 0) do={
  :if ([/interface bridge get $hbExistingBridge comment] != "HotBando hotspot bridge") do={ :error "bridge-hotbando exists without verified HotBando ownership" }
}
:local hbOperatorRadioBridgeConflict false
:do { :foreach w in=[/interface wireless find] do={
  :foreach p in=[/interface bridge port find where interface=$w] do={
    :if ([/interface bridge port get $p bridge] != "bridge-hotbando") do={ :set hbOperatorRadioBridgeConflict true }
  }
} } on-error={}
:do { :foreach w in=[/interface wifi find] do={
  :foreach p in=[/interface bridge port find where interface=$w] do={
    :if ([/interface bridge port get $p bridge] != "bridge-hotbando") do={ :set hbOperatorRadioBridgeConflict true }
  }
} } on-error={}
:if ($hbOperatorRadioBridgeConflict = true) do={ :error "A wireless interface is attached to an operator bridge; HotBando left it unchanged" }
:local hbForeignHotspotAddresses [/ip address find where interface="bridge-hotbando" and comment!="HotBando hotspot gateway"]
:if ([:len $hbForeignHotspotAddresses] > 0) do={ :error "bridge-hotbando has an address not owned by HotBando; refusing to remove it" }
:local hbExistingWireGuard [/interface wireguard find where name="wg-hotbando"]
:if ([:len $hbExistingWireGuard] > 1) do={ :error "Multiple wg-hotbando interfaces exist" }
:if ([:len $hbExistingWireGuard] > 0) do={
  :if ([/interface wireguard get $hbExistingWireGuard comment] != "HotBando WG interface" and [/interface wireguard get $hbExistingWireGuard public-key] != "${wireguard.routerPublicKey}") do={ :error "wg-hotbando exists without verified HotBando ownership" }
}
:local hbExistingPool [/ip pool find where name="hotbando-pool"]
:if ([:len $hbExistingPool] > 1) do={ :error "Multiple hotbando-pool resources exist" }
:local hbForeignPool [/ip pool find where name="hotbando-pool" and comment!="HotBando client pool"]
:if ([:len $hbForeignPool] > 0) do={ :error "hotbando-pool exists without verified HotBando ownership" }
:local hbExistingDhcp [/ip dhcp-server find where name="hotbando-dhcp"]
:if ([:len $hbExistingDhcp] > 1) do={ :error "Multiple hotbando-dhcp resources exist" }
:local hbForeignDhcp [/ip dhcp-server find where name="hotbando-dhcp" and comment!="HotBando DHCP"]
:if ([:len $hbForeignDhcp] > 0) do={ :error "hotbando-dhcp exists without verified HotBando ownership" }
:local hbExistingProfile [/ip hotspot profile find where name="hotbando-profile"]
:if ([:len $hbExistingProfile] > 1) do={ :error "Multiple hotbando-profile resources exist" }
:local hbForeignProfile [/ip hotspot profile find where name="hotbando-profile" and comment!="HotBando hotspot profile"]
:if ([:len $hbForeignProfile] > 0) do={ :error "hotbando-profile exists without verified HotBando ownership" }
:local hbExistingHotspot [/ip hotspot find where name="hotbando-server"]
:if ([:len $hbExistingHotspot] > 1) do={ :error "Multiple hotbando-server resources exist" }
:local hbForeignHotspot [/ip hotspot find where name="hotbando-server" and comment!="HotBando hotspot server"]
:if ([:len $hbForeignHotspot] > 0) do={ :error "hotbando-server exists without verified HotBando ownership" }
:if ([:len $hbExistingProfile] = 1) do={ :foreach hbServer in=[/ip hotspot find where profile="hotbando-profile"] do={
  :if ($hbServer != $hbExistingHotspot) do={ :error "hotbando-profile is shared with another hotspot server; left unchanged" }
} }
:if ([:len $hbExistingPool] = 1) do={ :foreach hbServer in=[/ip dhcp-server find where address-pool="hotbando-pool"] do={
  :if ($hbServer != $hbExistingDhcp) do={ :error "hotbando-pool is shared with another DHCP server; left unchanged" }
} }
:local hbExistingDhcpNetwork [/ip dhcp-server network find where address=${hotspotCidr}]
:if ([:len $hbExistingDhcpNetwork] > 1) do={ :error "Multiple DHCP networks match the HotBando subnet" }
:local hbForeignDhcpGateway [/ip dhcp-server network find where address=${hotspotCidr} and gateway!="${HOTSPOT_IP}"]
:local hbForeignDhcpDns [/ip dhcp-server network find where address=${hotspotCidr} and dns-server!="${HOTSPOT_IP}"]
:if ([:len $hbForeignDhcpGateway] > 0 or [:len $hbForeignDhcpDns] > 0) do={ :error "The existing DHCP network for this subnet conflicts with HotBando; it was left unchanged" }
:local hbForeignFreeProfile [/ip hotspot user profile find where name="hotbando-free" and comment!="HotBando free"]
:local hbForeignPaidProfile [/ip hotspot user profile find where name="hotbando-paid" and comment!="HotBando paid"]
:local hbForeignVipProfile [/ip hotspot user profile find where name="hotbando-vip" and comment!="HotBando VIP"]
:if ([:len $hbForeignFreeProfile] > 0 or [:len $hbForeignPaidProfile] > 0 or [:len $hbForeignVipProfile] > 0) do={ :error "A HotBando hotspot profile name is already used by an unowned profile; left unchanged" }
:local hbExistingFreeProfile [/ip hotspot user profile find where name="hotbando-free"]
:local hbExistingPaidProfile [/ip hotspot user profile find where name="hotbando-paid"]
:local hbExistingVipProfile [/ip hotspot user profile find where name="hotbando-vip"]
:if ([:len $hbExistingFreeProfile] > 1 or [:len $hbExistingPaidProfile] > 1 or [:len $hbExistingVipProfile] > 1) do={ :error "Duplicate HotBando hotspot user profiles exist" }
:local hbExistingHotspotAddress [/ip address find where comment="HotBando hotspot gateway"]
:if ([:len $hbExistingHotspotAddress] > 1) do={ :error "Multiple HotBando hotspot gateway addresses exist" }
:local hbExistingWgAddress [/ip address find where comment="HotBando WG address"]
:if ([:len $hbExistingWgAddress] > 1) do={ :error "Multiple HotBando WireGuard addresses exist" }
:local hbExistingServerPeer [/interface wireguard peers find where interface="wg-hotbando" and public-key="${wireguard.serverPublicKey}"]
:if ([:len $hbExistingServerPeer] > 1) do={ :error "Multiple HotBando server peers exist" }
:local hbExistingRadius [/radius find where comment="HotBando FreeRADIUS"]
:if ([:len $hbExistingRadius] > 1) do={ :error "Multiple HotBando RADIUS entries exist" }
:local hbForeignWatchdog [/system scheduler find where name="hotbando-watchdog" and comment!="HotBando watchdog"]
:if ([:len $hbForeignWatchdog] > 0) do={ :error "hotbando-watchdog exists without verified HotBando ownership" }
:local hbForeignHeartbeat [/system scheduler find where name="hotbando-heartbeat" and comment!="HotBando heartbeat"]
:if ([:len $hbForeignHeartbeat] > 0) do={ :error "hotbando-heartbeat exists without verified HotBando ownership" }
:local hbForeignPoll [/system scheduler find where name="hotbando-poll" and comment!="HotBando poll for approval"]
:if ([:len $hbForeignPoll] > 0) do={ :error "hotbando-poll exists without verified HotBando ownership" }
:local hbExistingPoll [/system scheduler find where name="hotbando-poll"]
:if ([:len $hbExistingPoll] > 1) do={ :error "Multiple hotbando-poll schedulers exist" }
:if ([/radius incoming get port] != 1700) do={ :error "RADIUS incoming is configured on a non-HotBando port; reconcile it with the owner before setup" }
${MIKROTIK_API_PASSWORD ? `:local hbApiGroupCheck [/user group find where name="hotbando-api"]
:if ([:len $hbApiGroupCheck] > 1) do={ :error "Multiple hotbando-api groups exist" }
:if ([:len $hbApiGroupCheck] = 1 and [/user group get $hbApiGroupCheck policy] != "read,api,rest-api") do={ :error "hotbando-api group has unexpected permissions; left unchanged" }
:local hbApiUserCheck [/user find where name="hotbando-api"]
:if ([:len $hbApiUserCheck] > 1) do={ :error "Multiple hotbando-api users exist" }
:if ([:len $hbApiUserCheck] = 1 and [/user get $hbApiUserCheck comment] != "HotBando API (least privilege)") do={ :error "hotbando-api user exists without verified HotBando ownership" }` : ``}
${HOTSPOT_ADMIN_PASSWORD ? `:local hbAdminUserCheck [/ip hotspot user find where name="admin"]
:if ([:len $hbAdminUserCheck] > 1) do={ :error "Multiple hotspot admin users exist" }
:if ([:len $hbAdminUserCheck] = 1 and [/ip hotspot user get $hbAdminUserCheck comment] != "HotBando admin") do={ :error "Hotspot admin user exists without verified HotBando ownership" }` : ``}

# ----------------------------------------------------------------------------
# 0. SYSTEM IDENTITY
# ----------------------------------------------------------------------------
/system identity set name="${sanitize(router.router_name || routerID)}"

# Create dedicated HotBando API user (least privilege).
# Only emitted when MIKROTIK_API_PASSWORD is configured — never a weak default.
${MIKROTIK_API_PASSWORD ? `:local hbApiGroup [/user group find where name="hotbando-api"]
:if ([:len $hbApiGroup] = 0) do={ /user group add name="hotbando-api" policy=read,api,rest-api skin=default }
:local hbApiUser [/user find where name="hotbando-api"]
:if ([:len $hbApiUser] = 0) do={
  /user add name="hotbando-api" group="hotbando-api" password="${sanitize(MIKROTIK_API_PASSWORD)}" comment="HotBando API (least privilege)"
} else={ /user set $hbApiUser group="hotbando-api" password="${sanitize(MIKROTIK_API_PASSWORD)}" comment="HotBando API (least privilege)" }` : `# HotBando API user not created: MIKROTIK_API_PASSWORD is not configured`}

# ----------------------------------------------------------------------------
# 1. INTERFACE DETECTION
#    WAN   = ether1 (uplink to modem)
#    HOTSPOT = dedicated bridge containing every wireless radio (2.4 & 5 GHz)
# ----------------------------------------------------------------------------
# Use :global for variables modified across blocks
:global wanIface "ether1"
:global hotspotIface "bridge-hotbando"

# Create the hotspot bridge (never delete it here — removing it detaches radios
# while DHCP/hotspot still reference it, which silently kills the portal).
:if ([:len $hbExistingBridge] = 0) do={ /interface bridge add name=bridge-hotbando disabled=no comment="HotBando hotspot bridge" }

:global wirelessCount 0

# Legacy wireless package (wlan1, wlan2, ...) on RouterOS 7 devices
# that still use it. RouterOS 6 is rejected above because it lacks WireGuard.
:global hbRadioConfigurationErrors 0
:do {
  :foreach w in=[/interface wireless find] do={
    :if ([:len [/interface bridge port find where interface=$w and bridge="bridge-hotbando"]] = 0) do={ :do { /interface bridge port add bridge=bridge-hotbando interface=$w comment="HotBando wireless port" } on-error={:set hbRadioConfigurationErrors ($hbRadioConfigurationErrors + 1)} }
    :do { /interface wireless set $w ssid="${sanitize(ssid)}" mode=ap-bridge disabled=no } on-error={:set hbRadioConfigurationErrors ($hbRadioConfigurationErrors + 1)}
    :set wirelessCount ($wirelessCount + 1)
  }
} on-error={}

# RouterOS 7 / wifi package (wifi1, wifi2, ... — hAP ax, cAP ax, etc.)
:do {
  :foreach w in=[/interface wifi find] do={
    :if ([:len [/interface bridge port find where interface=$w and bridge="bridge-hotbando"]] = 0) do={ :do { /interface bridge port add bridge=bridge-hotbando interface=$w comment="HotBando wireless port" } on-error={:set hbRadioConfigurationErrors ($hbRadioConfigurationErrors + 1)} }
    :do { /interface wifi set $w disabled=no ssid="${sanitize(ssid)}" } on-error={
      :do { /interface wifi set $w disabled=no configuration.ssid="${sanitize(ssid)}" } on-error={:set hbRadioConfigurationErrors ($hbRadioConfigurationErrors + 1)}
    }
    :set wirelessCount ($wirelessCount + 1)
  }
} on-error={}

:if ($wirelessCount = 0) do={
  :put "WARNING: no wireless radio found. Connect an AP to bridge-hotbando."
}
:if ($hbRadioConfigurationErrors > 0) do={ :error "One or more wireless radio settings failed; provisioning stopped before success" }

:put ("WAN interface: " . $wanIface)
:put ("Hotspot interface: " . $hotspotIface)
:put ("Wireless radios attached: " . $wirelessCount)

# ----------------------------------------------------------------------------
# 2. WIREGUARD TUNNEL TO HOTBANDO SERVER
# ----------------------------------------------------------------------------
:local hbWgIface [/interface wireguard find name="wg-hotbando"]
:if ([:len $hbWgIface] = 0) do={
  /interface wireguard add name="wg-hotbando" listen-port=13231 private-key="${wireguard.routerPrivateKey}" comment="HotBando WG interface"
} else={
  /interface wireguard set $hbWgIface listen-port=13231 private-key="${wireguard.routerPrivateKey}" comment="HotBando WG interface"
}

:local hbServerPeer [/interface wireguard peers find where interface="wg-hotbando" and public-key="${wireguard.serverPublicKey}"]
:if ([:len $hbServerPeer] > 1) do={ :error "Multiple HotBando server peers exist" }
:if ([:len $hbServerPeer] = 0) do={
  /interface wireguard peers add interface="wg-hotbando" public-key="${wireguard.serverPublicKey}" endpoint-address=${SERVER_PUBLIC_HOST} endpoint-port=${wireguardService.listenPort || 51820} allowed-address=${wireguardService.serverIp}/32 persistent-keepalive=25s comment="HotBando WG peer"
} else={
  /interface wireguard peers set $hbServerPeer interface="wg-hotbando" endpoint-address=${SERVER_PUBLIC_HOST} endpoint-port=${wireguardService.listenPort || 51820} allowed-address=${wireguardService.serverIp}/32 persistent-keepalive=25s comment="HotBando WG peer"
}

:local hbWgAddress [/ip address find where comment="HotBando WG address"]
:if ([:len $hbWgAddress] = 0) do={
  /ip address add address=${assignedIp}/32 interface="wg-hotbando" comment="HotBando WG address"
} else={
  :if ([:len $hbWgAddress] > 1) do={ :error "Multiple HotBando WireGuard addresses exist" }
  /ip address set $hbWgAddress address=${assignedIp}/32 interface="wg-hotbando"
}
# Drop the route we own before re-adding: RouterOS allows parallel routes to
# the same dst, so re-provisioning would otherwise accumulate dead entries.
:do { /ip route remove [find dst-address=${wireguardService.serverIp}/32 gateway="wg-hotbando"] } on-error={}
/ip route add dst-address=${wireguardService.serverIp}/32 gateway="wg-hotbando" comment="HotBando WG route"

# Firewall: allow WG tunnel traffic, router input & restrict API to tunnel
/ip firewall filter remove [find comment="HotBando WG input udp"]
/ip firewall filter remove [find comment="HotBando WG input tunnel"]
/ip firewall filter remove [find comment="HotBando WG forward in"]
/ip firewall filter remove [find comment="HotBando WG forward out"]
/ip firewall filter add chain=input protocol=udp dst-port=13231 action=accept place-before=0 comment="HotBando WG input udp"
/ip firewall filter add chain=input in-interface="wg-hotbando" action=accept place-before=0 comment="HotBando WG input tunnel"
/ip firewall filter add chain=forward in-interface="wg-hotbando" action=accept comment="HotBando WG forward in"
/ip firewall filter add chain=forward out-interface="wg-hotbando" action=accept comment="HotBando WG forward out"
:do { /interface list member add list=LAN interface="wg-hotbando" comment="HotBando WG LAN" } on-error={}
:local hbApiService [/ip service find where name="api"]
:local hbApiAddresses [/ip service get $hbApiService address]
:if ([:len $hbApiAddresses] = 0 or $hbApiAddresses = "0.0.0.0/0") do={
  /ip service set $hbApiService disabled=no
} else={
  :local hbApiNetworkAllowed false
  :foreach hbApiAddress in=[:toarray $hbApiAddresses] do={
    :if ($hbApiAddress = "${wireguardService.networkCidr}") do={ :set hbApiNetworkAllowed true }
  }
  :if ($hbApiNetworkAllowed = false) do={
    /ip service set $hbApiService disabled=no address=($hbApiAddresses . ",${wireguardService.networkCidr}")
  } else={ /ip service set $hbApiService disabled=no }
}

# ----------------------------------------------------------------------------
# 3. HOTSPOT + DHCP + DNS + NAT + RADIUS  (same as full bootstrap)
# ----------------------------------------------------------------------------
# Hotspot bridge already created in section 1 with wlan1 attached
# Just ensure it has the right IP and DHCP

:local hbHotspotAddress [/ip address find where comment="HotBando hotspot gateway"]
:if ([:len $hbHotspotAddress] = 0) do={
  /ip address add address=${HOTSPOT_IP}/${hotspotPrefixLen} interface=$hotspotIface network=${hotspotNetBase} comment="HotBando hotspot gateway"
} else={
  :if ([:len $hbHotspotAddress] > 1) do={ :error "Multiple HotBando hotspot gateway addresses exist" }
  /ip address set $hbHotspotAddress address=${HOTSPOT_IP}/${hotspotPrefixLen} interface=$hotspotIface network=${hotspotNetBase}
}

:local hbPool [/ip pool find where name="hotbando-pool"]
:if ([:len $hbPool] = 0) do={
  /ip pool add name="hotbando-pool" ranges=${hotspotNetPrefix}.100-${hotspotNetPrefix}.200 comment="HotBando client pool"
} else={ /ip pool set $hbPool ranges=${hotspotNetPrefix}.100-${hotspotNetPrefix}.200 comment="HotBando client pool" }
:local hbDhcp [/ip dhcp-server find where name="hotbando-dhcp"]
:if ([:len $hbDhcp] = 0) do={
  /ip dhcp-server add name="hotbando-dhcp" interface=$hotspotIface address-pool=hotbando-pool lease-time=1h disabled=no comment="HotBando DHCP"
} else={ /ip dhcp-server set $hbDhcp interface=$hotspotIface address-pool=hotbando-pool lease-time=1h disabled=no comment="HotBando DHCP" }
:local hbDhcpNetwork [/ip dhcp-server network find where address=${hotspotCidr}]
:if ([:len $hbDhcpNetwork] = 0) do={
  /ip dhcp-server network add address=${hotspotCidr} gateway=${HOTSPOT_IP} dns-server=${HOTSPOT_IP} comment="HotBando DHCP network"
} else={
  :if ([:len $hbDhcpNetwork] > 1) do={ :error "Multiple DHCP networks match the HotBando subnet" }
  :if ([/ip dhcp-server network get $hbDhcpNetwork gateway] != "${HOTSPOT_IP}") do={ :error "Existing DHCP network gateway conflicts with HotBando; left unchanged" }
  :if ([/ip dhcp-server network get $hbDhcpNetwork dns-server] != "${HOTSPOT_IP}") do={ :error "Existing DHCP network DNS conflicts with HotBando; left unchanged" }
}
# ^ hand out the router itself as DNS so the captive-portal names below resolve

:local hbDnsServers [/ip dns get servers]
:if ([:len $hbDnsServers] = 0) do={
  /ip dns set allow-remote-requests=yes servers=${HOTSPOT_DNS}
} else={
  :local hbHotspotDnsAlreadyPresent false
  :foreach hbDnsServer in=[:toarray $hbDnsServers] do={
    :if ($hbDnsServer = "${HOTSPOT_DNS}") do={ :set hbHotspotDnsAlreadyPresent true }
  }
  :if ($hbHotspotDnsAlreadyPresent) do={
    /ip dns set allow-remote-requests=yes
  } else={
    /ip dns set allow-remote-requests=yes servers=($hbDnsServers . ",${HOTSPOT_DNS}")
  }
}
/ip dns static remove [find comment="HotBando captive"]
/ip dns static add name="connectivitycheck.gstatic.com" address=${HOTSPOT_IP} ttl=1m comment="HotBando captive"
/ip dns static add name="connectivitycheck.android.com" address=${HOTSPOT_IP} ttl=1m comment="HotBando captive"
/ip dns static add name="captive.apple.com" address=${HOTSPOT_IP} ttl=1m comment="HotBando captive"
/ip dns static add name="msftconnecttest.com" address=${HOTSPOT_IP} ttl=1m comment="HotBando captive"
/ip dns static add name="www.msftconnecttest.com" address=${HOTSPOT_IP} ttl=1m comment="HotBando captive"
/ip dns static add name="msftncsi.com" address=${HOTSPOT_IP} ttl=1m comment="HotBando captive"
/ip dns static add name="www.msftncsi.com" address=${HOTSPOT_IP} ttl=1m comment="HotBando captive"
/ip dns static add name="detectportal.firefox.com" address=${HOTSPOT_IP} ttl=1m comment="HotBando captive"
/ip dns static add name="nmcheck.gnome.org" address=${HOTSPOT_IP} ttl=1m comment="HotBando captive"

/ip firewall nat remove [find comment="HotBando masquerade"]
/ip firewall nat add chain=srcnat src-address=${hotspotCidr} action=masquerade comment="HotBando masquerade"
# Remove the old, backwards WAN->hotspot redirects (they hijack inbound web
# traffic and are not needed: the hotspot server redirects clients itself).
/ip firewall nat remove [find comment="HotBando http"]
/ip firewall nat remove [find comment="HotBando https"]
# Force client DNS through the router so captive detection is deterministic.
/ip firewall nat remove [find comment="HotBando dns"]
/ip firewall nat add chain=dstnat protocol=udp dst-port=53 in-interface=$hotspotIface action=redirect to-ports=53 comment="HotBando dns"
/ip firewall nat add chain=dstnat protocol=tcp dst-port=53 in-interface=$hotspotIface action=redirect to-ports=53 comment="HotBando dns"
/ip firewall filter remove [find comment="HotBando DNS"]
/ip firewall filter add chain=input protocol=udp dst-port=53 in-interface=$hotspotIface action=accept place-before=0 comment="HotBando DNS"
/ip firewall filter add chain=input protocol=tcp dst-port=53 in-interface=$hotspotIface action=accept place-before=0 comment="HotBando DNS"

# Update the identified HotBando profile/server in place to avoid disconnecting
# clients during a retry. Same-name unowned resources were rejected in preflight.
:local hbProfile [/ip hotspot profile find where name="hotbando-profile"]
:if ([:len $hbProfile] = 0) do={
  /ip hotspot profile add name="hotbando-profile" login-by=http-pap,http-chap,mac html-directory=hotspot use-radius=yes radius-accounting=yes radius-interim-update=30s radius-mac-format=XX:XX:XX:XX:XX:XX hotspot-address=${HOTSPOT_IP} dns-name="hotspot.hotbando.local" comment="HotBando hotspot profile"
} else={
  /ip hotspot profile set $hbProfile login-by=http-pap,http-chap,mac html-directory=hotspot use-radius=yes radius-accounting=yes radius-interim-update=30s radius-mac-format=XX:XX:XX:XX:XX:XX hotspot-address=${HOTSPOT_IP} dns-name="hotspot.hotbando.local" comment="HotBando hotspot profile"
}
# mac-auth-mode is unavailable on very old RouterOS builds; set it separately
# so the profile is still created (and the portal still works) if unsupported.
:do { /ip hotspot profile set [find name="hotbando-profile"] mac-auth-mode=mac-as-username-and-password } on-error={}
:local hbHotspotServer [/ip hotspot find where name="hotbando-server"]
:if ([:len $hbHotspotServer] = 0) do={
  /ip hotspot add name="hotbando-server" interface=$hotspotIface address-pool=hotbando-pool profile=hotbando-profile disabled=no comment="HotBando hotspot server"
} else={ /ip hotspot set $hbHotspotServer interface=$hotspotIface address-pool=hotbando-pool profile=hotbando-profile disabled=no comment="HotBando hotspot server" }

/ip hotspot walled-garden remove [find comment="HotBando server"]
/ip hotspot walled-garden remove [find comment="HotBando server (www)"]
/ip hotspot walled-garden remove [find comment="HotBando portal"]
/ip hotspot walled-garden remove [find comment="HotBando portal (www)"]
/ip hotspot walled-garden remove [find comment="HotBando portal CSS"]
/ip hotspot walled-garden remove [find comment="HotBando portal fonts"]
/ip hotspot walled-garden remove [find comment="HotBando portal icons"]
/ip hotspot walled-garden remove [find comment="HotBando portal libs"]
# IP-level rules live in the "ip" submenu, where the action is accept (not
# allow). Clear our old entries first so re-provisioning is idempotent.
/ip hotspot walled-garden ip remove [find comment="HotBando server IP"]
/ip hotspot walled-garden ip remove [find comment="HotBando DNS"]
${serverWalledGardenRules()}
/ip hotspot walled-garden ip add action=accept protocol=udp dst-port=53 comment="HotBando DNS"
/ip hotspot walled-garden ip add action=accept protocol=tcp dst-port=53 comment="HotBando DNS"
# IMPORTANT: never whitelist the OS captive-portal probe hosts
# (connectivitycheck.gstatic.com, captive.apple.com, msftconnecttest.com,
# detectportal.firefox.com, ...). Whitelisting them lets the phone's probe
# succeed, so the OS reports "connected, internet works" and never opens the
# captive portal. Leave them intercepted so the hotspot redirects the probe.
# Portal CDN (Tailwind, fonts, icons) so the login page renders fully
# inside the phone captive browser before login
/ip hotspot walled-garden add action=allow dst-host="cdn.tailwindcss.com" comment="HotBando portal CSS"
/ip hotspot walled-garden add action=allow dst-host="fonts.googleapis.com" comment="HotBando portal fonts"
/ip hotspot walled-garden add action=allow dst-host="fonts.gstatic.com" comment="HotBando portal fonts"
/ip hotspot walled-garden add action=allow dst-host="cdnjs.cloudflare.com" comment="HotBando portal icons"
/ip hotspot walled-garden add action=allow dst-host="unpkg.com" comment="HotBando portal libs"
/ip hotspot walled-garden add action=allow dst-host="cdn.jsdelivr.net" comment="HotBando portal libs"

:local hbRadius [/radius find where comment="HotBando FreeRADIUS"]
:if ([:len $hbRadius] > 1) do={ :error "Multiple HotBando RADIUS entries exist" }
:if ([:len $hbRadius] = 0) do={
  /radius add address=${wireguardService.serverIp} secret="${sanitize(RADIUS_SECRET)}" service=hotspot authentication-port=1812 accounting-port=1813 timeout=3000ms src-address=${assignedIp} comment="HotBando FreeRADIUS"
} else={
  /radius set $hbRadius address=${wireguardService.serverIp} secret="${sanitize(RADIUS_SECRET)}" service=hotspot authentication-port=1812 accounting-port=1813 timeout=3000ms src-address=${assignedIp}
}
/radius incoming set accept=yes

:local hbFreeProfile [/ip hotspot user profile find where name="hotbando-free"]
:if ([:len $hbFreeProfile] = 0) do={ /ip hotspot user profile add name="hotbando-free" rate-limit="3M/3M 512K/512K 2000/2000" idle-timeout=30m session-timeout=2h comment="HotBando free" } else={ /ip hotspot user profile set $hbFreeProfile rate-limit="3M/3M 512K/512K 2000/2000" idle-timeout=30m session-timeout=2h comment="HotBando free" }
:local hbPaidProfile [/ip hotspot user profile find where name="hotbando-paid"]
:if ([:len $hbPaidProfile] = 0) do={ /ip hotspot user profile add name="hotbando-paid" rate-limit="12M/12M 1M/1M 5000/5000" idle-timeout=1h session-timeout=24h comment="HotBando paid" } else={ /ip hotspot user profile set $hbPaidProfile rate-limit="12M/12M 1M/1M 5000/5000" idle-timeout=1h session-timeout=24h comment="HotBando paid" }
:local hbVipProfile [/ip hotspot user profile find where name="hotbando-vip"]
:if ([:len $hbVipProfile] = 0) do={ /ip hotspot user profile add name="hotbando-vip" rate-limit="50M/50M 5M/5M 10000/10000" idle-timeout=2h session-timeout=168h comment="HotBando VIP" } else={ /ip hotspot user profile set $hbVipProfile rate-limit="50M/50M 5M/5M 10000/10000" idle-timeout=2h session-timeout=168h comment="HotBando VIP" }

# Only emit the admin hotspot user when a strong password is configured.
${HOTSPOT_ADMIN_PASSWORD ? `:local hbAdminUser [/ip hotspot user find where name="admin"]
:if ([:len $hbAdminUser] = 0) do={ /ip hotspot user add name="admin" password="${sanitize(HOTSPOT_ADMIN_PASSWORD)}" profile=hotbando-vip server=hotbando-server comment="HotBando admin" } else={ /ip hotspot user set $hbAdminUser password="${sanitize(HOTSPOT_ADMIN_PASSWORD)}" profile=hotbando-vip server=hotbando-server comment="HotBando admin" }` : `# HotBando admin hotspot user not created: HOTSPOT_ADMIN_PASSWORD is not configured`}

/system scheduler remove [find name="hotbando-watchdog" comment="HotBando watchdog"]
/system scheduler add name="hotbando-watchdog" interval=2m on-event={
  :do { /ip hotspot set [find name="hotbando-server"] disabled=no } on-error={}
  :do { /radius enable [find comment="HotBando FreeRADIUS"] } on-error={}
  :do { /interface wireguard set [find name="wg-hotbando"] disabled=no } on-error={}
  :do { /ip service set [find name="api"] disabled=no } on-error={}
  :do { /radius set [find comment="HotBando FreeRADIUS"] address=${wireguardService.serverIp} src-address=${assignedIp} timeout=3000ms } on-error={}
} comment="HotBando watchdog"

# ----------------------------------------------------------------------------
# 4. WIFI SSID
#    (handled in section 1 together with the bridge membership so that both
#     legacy wireless and RouterOS 7 wifi radios are covered)
# ----------------------------------------------------------------------------

# ----------------------------------------------------------------------------
# 5. HEARTBEAT + REMOTE CONFIG PULL
#    Phones home hourly. The server can push updated config via the
#    /api/zero-touch/provision endpoint when router settings change.
# ----------------------------------------------------------------------------
# Stop the approval poller — config is now applied
:do { /system scheduler remove [find name="hotbando-poll" comment="HotBando poll for approval"] } on-error={}
:global hbPollUrl ""

# ----------------------------------------------------------------------------
# 6. CAPTIVE PORTAL REDIRECT PAGE
#    Replaces the stock MikroTik login page. It immediately sends the client
#    to the HotBando portal (which handles registration/payment), with a
#    visible button as a fallback if the meta refresh is blocked.
# ----------------------------------------------------------------------------
:delay 1
# A missing login.html must never abort the whole import (import stops at the
# first uncaught error, which would strand the router mid-provision).
:do { /file remove hotspot/login.html } on-error={}
:local portalUrl "${PUBLIC_BASE_URL}/hotspot?router_id=${routerID}&mac=\\$(mac)&ip=\\$(ip)"
:local loginHtml "<!-- HotBando -->\\n<html>\\n<head>\\n<meta charset='utf-8'>\\n<meta http-equiv='refresh' content='0;url=$portalUrl'>\\n<meta name='viewport' content='width=device-width,initial-scale=1'>\\n<title>HotBando WiFi</title>\\n</head>\\n<body style='margin:0;font-family:system-ui,Arial,sans-serif;background:#0b0b12;color:#fff;display:flex;align-items:center;justify-content:center;min-height:100vh'>\\n<div style='text-align:center;padding:24px;max-width:340px'>\\n<div style='font-size:42px;margin-bottom:12px'>&#128246;</div>\\n<h2 style='margin:0 0 8px'>HotBando WiFi</h2>\\n<p style='color:#9ca3af;margin:0 0 18px'>Inafungua HotBando portal...</p>\\n<a href='$portalUrl' style='display:inline-block;background:#FF7A30;color:#fff;text-decoration:none;padding:12px 22px;border-radius:10px;font-weight:700'>Open HotBando</a>\\n</div>\\n<script>window.location.href='$portalUrl';</script>\\n</body>\\n</html>\\n"
/file add name="hotspot/login.html" contents=$loginHtml

# Install the completion heartbeat only after all required setup commands and
# the captive portal file have been applied. The server still verifies WG.
/system scheduler remove [find name="hotbando-heartbeat" comment="HotBando heartbeat"]
/system scheduler add name="hotbando-heartbeat" interval=2m start-time=startup on-event={
  :local hbHeartbeatSecret [:convert "${sanitize(ROUTER_REGISTRATION_SECRET)}" to=url]
  :local hbHeartbeatRouter [:convert "${sanitize(routerID)}" to=url]
  :do { /tool fetch url="${PUBLIC_BASE_URL}/api/zero-touch/heartbeat" http-method=post http-header-field="Content-Type:application/x-www-form-urlencoded" http-data=("secret=" . $hbHeartbeatSecret . "&router_id=" . $hbHeartbeatRouter . "&setup_complete=1") mode=https keep-result=no check-certificate=yes } on-error={}
} comment="HotBando heartbeat"
:local hbHeartbeatSecret [:convert "${sanitize(ROUTER_REGISTRATION_SECRET)}" to=url]
:local hbHeartbeatRouter [:convert "${sanitize(routerID)}" to=url]
:do { /tool fetch url="${PUBLIC_BASE_URL}/api/zero-touch/heartbeat" http-method=post http-header-field="Content-Type:application/x-www-form-urlencoded" http-data=("secret=" . $hbHeartbeatSecret . "&router_id=" . $hbHeartbeatRouter . "&setup_complete=1") mode=https keep-result=no check-certificate=yes } on-error={ :put "Configuration commands completed; server will mark online after a fresh WireGuard handshake." }

:put "============================================="
:put "HotBando configuration script reached its final step. Online status awaits server handshake verification."
:put "Router: ${routerID}  WG IP: ${assignedIp}"
:put "SSID: ${sanitize(ssid)}"
:put "============================================="
`;
}

module.exports = {
    registerRouter,
    connectRouter,
    provisionRouter,
    generateProvisionScript,
    generateBootstrapScript,
    generateWaitScript,
    ROUTER_REGISTRATION_SECRET
};
