/**
 * Router Zero-Touch Provisioning
 *
 * Two-phase flow so a layman just plugs in the router and the OWNER controls
 * when it goes live:
 *
 *   PHASE 1 — REGISTER (router phones home):
 *     Router boots, runs an owner-issued one-time bootstrap script. Server
 *     creates the router as PENDING (no WG peer yet, no full config) and
 *     returns a small wait script. The router polls POST /provision.
 *
 *   PHASE 2 — CONNECT (owner clicks a button from anywhere):
 *     Owner opens the admin panel, sees the PENDING router, clicks "Connect".
 *     Server adds the WG peer, marks the router CONFIGURING, and a later
 *     authenticated poll may download the FULL provisioning script and
 *     imports it → WG tunnel up → heartbeat → router shows ONLINE.
 *
 * After WG is up the server manages the router over the tunnel
 * (host = assigned WG IP), so it can be configured from anywhere in Tanzania,
 * not just from the LAN it sits on.
 */

const crypto = require('crypto');
const db = require('../config/database');
const wireguardService = require('./wireguard');
const logger = require('./logger');
const { encrypt } = require('./encryption');
const { resolveRouterIdentity, normalizeRouterId, routerIdFromSerial } = require('./routerIdentity');
const { getPublicBaseUrl } = require('./publicBaseUrl');
const { withConsumedSession, hashToken } = require('../services/routerProvisioningSessions');
const { createCredentialSet, insertCredentialSet } = require('../services/routerCredentials');
// Public UDP endpoint for WireGuard/RADIUS, not the customer-facing app URL.
// Render's HTTP hostname belongs in PUBLIC_BASE_URL and cannot receive UDP.
const SERVER_PUBLIC_HOST = process.env.SERVER_PUBLIC_HOST || process.env.SERVER_PUBLIC_IP || 'hotbandowifi.online';
const SERVER_PUBLIC_IS_IP = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(SERVER_PUBLIC_HOST);

function resolvePublicBaseUrl() {
    return getPublicBaseUrl();
}

const PUBLIC_BASE_URL = resolvePublicBaseUrl();
const PUBLIC_HOSTNAME = new URL(PUBLIC_BASE_URL).hostname;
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
async function resolveRouter({ serial, identity, model, firmware, publicIp, routerId, locationId }, executor = db) {
    if (!serial || !String(serial).trim()) {
        if (!routerId) throw new Error('A verified router serial number is required for registration');
        const existing = await resolveRouterIdentity({ routerId }, executor);
        if (!existing.router) {
            throw new Error('A verified router serial number is required to create a router record');
        }
        return { router: existing.router, created: false };
    }
    // Check BOTH identifiers independently before any write. If they point at
    // different router records, resolveRouterIdentity throws a conflict and no
    // INSERT/UPDATE is attempted. Existing records are reused unchanged.
    const resolved = await resolveRouterIdentity({ routerId, serial }, executor);
    let router = resolved.router;
    let created = false;

    if (!router) {
        // New records always use the stable physical serial identity. A
        // caller-supplied ID can resolve an existing legacy row above, but it
        // can never create a random-ID-only router record.
        normalizeRouterId(routerId);
        const id = routerIdFromSerial(serial);
        const name = identity || `HotBando ${id}`;
        const [result] = await executor.execute(
            `INSERT INTO mikrotiks
                (router_id, router_name, host, port, \`user\`, password, ssid, status, setup_status, setup_step,
                 serial_number, model, firmware_version, location_id)
             VALUES (?, ?, '', 8728, 'admin', ?, ?, 'offline', 'pending', 1, ?, ?, ?, ?)`,
            [id, name, encrypt('admin'), DEFAULT_SSID, serial || null, model || null, firmware || null, locationId || null]
        );
        const [rows] = await executor.execute('SELECT * FROM mikrotiks WHERE id = ?', [result.insertId]);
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
    if (!payload.provisioningSecret) throw new Error('A one-time owner-issued provisioning credential is required');

    return withConsumedSession({
        secret: payload.provisioningSecret,
        serialNumber: serial,
        routerId: payload.routerId || null
    }, async ({ connection, session }) => {
        const intendedRouterId = session.target_router_id || routerId || null;
        const { router, created } = await resolveRouter({
            serial, identity, model, firmware, publicIp, routerId: intendedRouterId, locationId
        }, connection);
        if (!router) throw new Error('Router identity could not be resolved');
        if (router.setup_status && !['pending', 'failed'].includes(router.setup_status)) {
            throw new Error('This router is already enrolled; use credential rotation instead');
        }

        const existingCredentials = await connection.execute(
            'SELECT router_id, revoked_at FROM router_credentials WHERE router_id = ?', [router.router_id]
        );
        if (existingCredentials[0]?.[0] && !existingCredentials[0][0].revoked_at) {
            throw new Error('This router already has active credentials; use credential rotation instead');
        }

        const keypair = router.wireguard_public_key && router.wireguard_private_key
            ? { publicKey: router.wireguard_public_key, privateKey: router.wireguard_private_key }
            : wireguardService.generateKeyPair();
        const presharedKey = router.wireguard_preshared_key || wireguardService.generatePresharedKey();
        const assignedIp = router.wireguard_ip || await wireguardService.getNextAvailableIp();
        const credentials = createCredentialSet();
        await connection.execute(
            `UPDATE mikrotiks SET wireguard_ip = ?, wireguard_public_key = ?, wireguard_private_key = ?,
                wireguard_preshared_key = ?, wireguard_configured = 0, host = '', status = 'offline',
                setup_status = 'pending', setup_step = 1, setup_completed_at = NULL,
                ssid = COALESCE(?, ssid), serial_number = ?, model = COALESCE(?, model),
                firmware_version = COALESCE(?, firmware_version), last_seen = NOW()
             WHERE router_id = ?`,
            [assignedIp, keypair.publicKey, keypair.privateKey, presharedKey, ssid || null, serial,
                model || null, firmware || null, router.router_id]
        );
        if (existingCredentials[0]?.[0]) {
            await connection.execute(
                `UPDATE router_credentials SET heartbeat_token_hash = ?, poll_token_hash = ?, management_token_hash = ?,
                    heartbeat_token_encrypted = ?, poll_token_encrypted = ?, management_token_encrypted = ?,
                    config_mac_key_encrypted = ?, pending_heartbeat_token_hash = NULL, pending_heartbeat_token_encrypted = NULL,
                    pending_poll_token_hash = NULL, pending_poll_token_encrypted = NULL,
                    pending_management_token_hash = NULL, pending_management_token_encrypted = NULL,
                    pending_config_mac_key_encrypted = NULL,
                    pending_expires_at = NULL, revoked_at = NULL, generation = generation + 1, rotated_at = NOW()
                 WHERE router_id = ?`,
                [hashToken(credentials.heartbeatToken), hashToken(credentials.pollToken), hashToken(credentials.managementToken),
                    encrypt(credentials.heartbeatToken), encrypt(credentials.pollToken), encrypt(credentials.managementToken),
                    encrypt(credentials.configMacKey), router.router_id]
            );
        } else {
            await insertCredentialSet(connection, router.router_id, credentials);
        }
        const [rows] = await connection.execute('SELECT * FROM mikrotiks WHERE router_id = ?', [router.router_id]);
        const current = rows[0];
        const waitScript = generateWaitScript({
            routerID: current.router_id,
            routerName: current.router_name || current.router_id,
            assignedIp: current.wireguard_ip,
            credentials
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
    });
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
        status: 'configuring'
    };
}

/**
 * One-touch site bootstrap: dynamic version of
 * freeradius/mikrotik-zero-touch.ready.rsc with the CURRENT server
 * IP/port/secret baked in. Admin copies it (or sends via WhatsApp);
 * the site person pastes once into WebFig Terminal on the fresh router.
 * Everything after that is automatic (register → Connect → provision).
 */
function generateBootstrapScript({ registrationSecret, expectedSerial, targetRouterId = '', sessionId = '' } = {}) {
    if (typeof registrationSecret !== 'string' || registrationSecret.length < 40) {
        throw new Error('A generated one-time provisioning secret is required');
    }
    if (!expectedSerial || !String(expectedSerial).trim()) throw new Error('The intended router serial number is required');
    if (!/^[0-9a-f-]{36}$/i.test(sessionId)) throw new Error('A provisioning session ID is required');
    const fileStem = `hb-enroll-${sessionId}`;
    return `# HotBando one-time router enrollment
# Server: ${PUBLIC_BASE_URL}
# Intended serial: ${sanitize(expectedSerial)}
# Session: ${sessionId}
# Run only on the router whose serial the owner approved.

:onerror hbEnrollmentError in={
:local hbVersion [/system resource get version]
:put ("RouterOS detected: " . $hbVersion)
:local hbDot [:find $hbVersion "."]
:if ([:typeof $hbDot] = "nil") do={ :error "Cannot parse RouterOS version; no changes were made" }
:local hbMajor [:tonum [:pick $hbVersion 0 $hbDot]]
:local hbMinorEnd [:find $hbVersion "." ($hbDot + 1)]
:if ([:typeof $hbMinorEnd] = "nil") do={ :set hbMinorEnd [:len $hbVersion] }
:local hbMinor [:tonum [:pick $hbVersion ($hbDot + 1) $hbMinorEnd]]
:if (($hbMajor < 7) or ($hbMajor = 7 and $hbMinor < 19)) do={ :error "HotBando secure enrollment requires RouterOS 7.19 or newer; no changes were made" }
:local hbShaProbe ""
:set hbShaProbe [:convert "HotBando SHA-512 capability probe" transform=sha512]
:if ([:len $hbShaProbe] != 128) do={ :error "RouterOS SHA-512 support is required; enrollment stopped before sending the credential" }
:set hbShaProbe ""
:local hbResolvedAddress [:resolve "${PUBLIC_HOSTNAME}"]

:local hbSerial [/system routerboard get serial-number]
:if ([:len $hbSerial] = 0) do={ :error "RouterBOARD serial is empty; enrollment stopped" }
:local hbIdentity [/system identity get name]
:local hbModel [/system resource get board-name]
:local hbFirmware [/system resource get version]
:local hbEnrollmentSecret "${sanitize(registrationSecret)}"
:local hbExpectedSerial "${sanitize(expectedSerial)}"
:local hbRouterId "${sanitize(targetRouterId)}"
:local hbPostData ("secret=" . [:convert $hbEnrollmentSecret to=url] . "&serial=" . [:convert $hbSerial to=url] . "&expected_serial=" . [:convert $hbExpectedSerial to=url] . "&identity=" . [:convert $hbIdentity to=url] . "&model=" . [:convert $hbModel to=url] . "&firmware=" . [:convert $hbFirmware to=url] . "&router_id=" . [:convert $hbRouterId to=url])
:local hbResponseFile "${fileStem}-response.rsc"
:local hbVerifiedFile "${fileStem}-verified.rsc"
:local hbAccepted false
:for hbAttempt from=1 to=3 do={
  :do { /file remove [find name=$hbResponseFile] } on-error={}
  :do { /file remove [find name=$hbVerifiedFile] } on-error={}
  :local hbFetchFailed false
  :onerror hbFetchError in={
    /tool fetch url="${PUBLIC_BASE_URL}/api/zero-touch/register" http-method=post http-header-field="Content-Type:application/x-www-form-urlencoded" http-data=$hbPostData dst-path=$hbResponseFile mode=https check-certificate=yes
  } do={
    :set hbFetchFailed true
    :put ("Registration request failed: " . $hbFetchError)
  }
  :if (!$hbFetchFailed) do={
    :do {
    :local hbSize 0
    :do { :set hbSize [/file get [/file find name=$hbResponseFile] size] } on-error={ :set hbSize 0 }
    :if (($hbSize > 100) and ($hbSize < 12000)) do={
      :local hbEnvelope [/file get [/file find name=$hbResponseFile] contents as-string]
      :local hbTag "# HB-MAC "
      :local hbMacStart [:find $hbEnvelope $hbTag]
      :if ([:typeof $hbMacStart] != "nil") do={
        :local hbMacValueStart ($hbMacStart + [:len $hbTag])
        :local hbMacLineEnd [:find $hbEnvelope "\\n" $hbMacValueStart]
        :if ([:typeof $hbMacLineEnd] != "nil") do={
          :local hbExpectedMac [:pick $hbEnvelope $hbMacValueStart $hbMacLineEnd]
          :local hbPayloadStart ($hbMacLineEnd + 1)
          :local hbPayload [:pick $hbEnvelope $hbPayloadStart [:len $hbEnvelope]]
          :local hbPayloadHash [:convert $hbPayload transform=sha512]
          :local hbMacKey [:pick [:convert $hbEnrollmentSecret transform=sha512] 0 64]
          :local hbActualMac [:convert ("HotBando-Provisioning-v1:" . $hbMacKey . ":" . $hbPayloadHash) transform=sha512]
          :if (($hbActualMac = $hbExpectedMac) and ([:find $hbPayload "# HotBando Router — REGISTERED"] >= 0)) do={
            /file add name=$hbVerifiedFile contents=$hbPayload
            :set hbAccepted true
          }
        }
      }
    }
    } on-error={ :set hbAccepted false }
  }
  :do { /file remove [find name=$hbResponseFile] } on-error={}
  :if ($hbAccepted) do={ :break }
  :do { /file remove [find name=$hbVerifiedFile] } on-error={}
  :if ($hbAttempt < 3) do={ :delay 3s }
}
:set hbEnrollmentSecret ""
:set hbPostData ""
:if (!$hbAccepted) do={
  :do { /file remove [find name=$hbResponseFile] } on-error={}
  :do { /file remove [find name=$hbVerifiedFile] } on-error={}
  :error "Enrollment failed. Confirm the one-time credential is current and the target serial is correct."
}

# The response is imported only after its one-time-secret authenticated manifest verifies.
:do { /import file-name=$hbVerifiedFile } on-error={
  :do { /file remove [find name=$hbVerifiedFile] } on-error={}
  :error "Enrollment response import failed; setup is not complete"
}
:do { /file remove [find name=$hbVerifiedFile] } on-error={}
:put "Enrollment accepted. Router remains pending until explicit owner approval."
} do={ :put ("Enrollment stopped safely: " . $hbEnrollmentError . ". Setup was not confirmed.") }
`;
}
function generateWaitScript({ routerID, routerName, assignedIp, credentials }) {
    if (!credentials?.heartbeatToken || !credentials?.pollToken || !credentials?.configMacKey) {
        throw new Error('Per-router credentials are required to generate the wait script');
    }
    return `# HotBando Router — REGISTERED, awaiting owner approval
# Router: ${sanitize(routerID)} — ${sanitize(routerName)}
# Reserved WireGuard IP: ${sanitize(assignedIp)}
# This script contains router-scoped credentials; keep it private.

:local hbPollSchedulers [/system scheduler find where name="hotbando-poll"]
:if ([:len $hbPollSchedulers] > 1) do={ :error "Duplicate HotBando poll schedulers; left unchanged" }
:if ([:len $hbPollSchedulers] = 1 and [/system scheduler get $hbPollSchedulers comment] != "HotBando poll v2") do={ :error "hotbando-poll is not owned by HotBando; left unchanged" }
:local hbHeartbeatSchedulers [/system scheduler find where name="hotbando-heartbeat"]
:if ([:len $hbHeartbeatSchedulers] > 1) do={ :error "Duplicate HotBando heartbeat schedulers; left unchanged" }
:if ([:len $hbHeartbeatSchedulers] = 1 and [/system scheduler get $hbHeartbeatSchedulers comment] != "HotBando heartbeat v2") do={ :error "hotbando-heartbeat is not owned by HotBando; left unchanged" }
:do { /system scheduler remove [find name="hotbando-poll" comment="HotBando poll v2"] } on-error={}
:do { /system scheduler remove [find name="hotbando-heartbeat" comment="HotBando heartbeat v2"] } on-error={}

/system scheduler add name="hotbando-poll" interval=2m start-time=startup on-event={
  :local hbRouterId "${sanitize(routerID)}"
  :local hbPollToken "${sanitize(credentials.pollToken)}"
  :local hbConfigKey "${sanitize(credentials.configMacKey)}"
  :local hbPackageFile "hb-provision-package.rsc"
  :local hbVerifiedFile "hb-provision-verified.rsc"
  :do { /file remove [find name=$hbPackageFile] } on-error={}
  :do { /file remove [find name=$hbVerifiedFile] } on-error={}
  :local hbFetchFailed false
  :do {
    /tool fetch url="${PUBLIC_BASE_URL}/api/zero-touch/provision" http-method=post http-header-field="Content-Type:application/x-www-form-urlencoded" http-data=("router_id=" . [:convert $hbRouterId to=url] . "&credential=" . [:convert $hbPollToken to=url]) dst-path=$hbPackageFile mode=https check-certificate=yes
  } on-error={ :set hbFetchFailed true }
  :if (!$hbFetchFailed) do={
    :do {
    :local hbSize 0
    :do { :set hbSize [/file get [/file find name=$hbPackageFile] size] } on-error={ :set hbSize 0 }
    :if (($hbSize > 300) and ($hbSize < 120000)) do={
      :local hbPackage [/file get [/file find name=$hbPackageFile] contents as-string]
      :local hbMacTag "# HB-MAC "
      :local hbMacStart [:find $hbPackage $hbMacTag]
      :if ([:typeof $hbMacStart] = "nil") do={ :error "Provisioning package has no authenticated manifest" }
      :local hbMacValueStart ($hbMacStart + [:len $hbMacTag])
      :local hbMacLineEnd [:find $hbPackage "\\n" $hbMacValueStart]
      :if ([:typeof $hbMacLineEnd] = "nil") do={ :error "Provisioning manifest is malformed" }
      :local hbExpectedMac [:pick $hbPackage $hbMacValueStart $hbMacLineEnd]
      :local hbPayloadStart ($hbMacLineEnd + 1)
      :local hbPayload [:pick $hbPackage $hbPayloadStart [:len $hbPackage]]
      :local hbPayloadDigest [:convert $hbPayload transform=sha512]
      :local hbActualMac [:convert ("HotBando-Provisioning-v1:" . $hbConfigKey . ":" . $hbPayloadDigest) transform=sha512]
      :if ($hbActualMac != $hbExpectedMac) do={ :error "Provisioning package authentication failed; no configuration was imported" }
      /file add name=$hbVerifiedFile contents=$hbPayload
      :do { /import file-name=$hbVerifiedFile } on-error={
        :do { /file remove [find name=$hbVerifiedFile] } on-error={}
        :error "Approved provisioning configuration import failed"
      }
    }
    } on-error={
      :do { /file remove [find name=$hbPackageFile] } on-error={}
      :do { /file remove [find name=$hbVerifiedFile] } on-error={}
    }
  }
  :do { /file remove [find name=$hbPackageFile] } on-error={}
  :do { /file remove [find name=$hbVerifiedFile] } on-error={}
} comment="HotBando poll v2"

/system scheduler add name="hotbando-heartbeat" interval=2m start-time=startup on-event={
  :local hbRouterId "${sanitize(routerID)}"
  :local hbHeartbeatToken "${sanitize(credentials.heartbeatToken)}"
  :do { /tool fetch url="${PUBLIC_BASE_URL}/api/zero-touch/heartbeat" http-method=post http-header-field="Content-Type:application/x-www-form-urlencoded" http-data=("router_id=" . [:convert $hbRouterId to=url] . "&credential=" . [:convert $hbHeartbeatToken to=url]) mode=https keep-result=no check-certificate=yes } on-error={}
} comment="HotBando heartbeat v2"
:put "Router is pending owner approval. No HotBando network configuration has been applied."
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
        return { router, assignedIp: router.wireguard_ip, script: '# HotBando PENDING: awaiting explicit owner approval\n', pending: true };
    }
    if (router.setup_status === 'configured') {
        return { router, assignedIp: router.wireguard_ip, script: '# HotBando CONFIGURED: no repeated import\n', pending: true, status: 'configured' };
    }
    if (router.setup_status !== 'configuring') {
        throw new Error(`Router is not approved for configuration (setup_status=${router.setup_status || 'unknown'})`);
    }

    const [rows] = await db.execute('SELECT * FROM mikrotiks WHERE router_id = ?', [routerID]);
    const current = rows[0];
    if (!current) throw new Error('Router not found after resolve');

    const assignedIp = current.wireguard_ip || await wireguardService.getNextAvailableIp();

    const serverKeys = wireguardService.ensureServerKeys();

    // Ensure the WG peer is present on the server (re-applying configs can re-trigger)
    await wireguardService.addPeerToServer(routerID, current.wireguard_public_key, assignedIp);

    const credentials = await require('../services/routerCredentials').getRouterCredentialSet(routerID);
    if (!credentials) throw new Error('Router credentials are missing or revoked');
    const script = generateProvisionScript({
        router: current,
        routerID,
        assignedIp,
        credentials,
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
function generateProvisionScript({ router, routerID, assignedIp, wireguard, credentials }) {
    if (!credentials?.heartbeatToken) throw new Error('Per-router heartbeat credential is required to generate the provisioning script');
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
/system scheduler remove [find name="hotbando-heartbeat" comment="HotBando heartbeat v2"]
/system scheduler add name="hotbando-heartbeat" interval=2m start-time=startup on-event={
  :local hbHeartbeatCredential "${sanitize(credentials.heartbeatToken)}"
  :local hbHeartbeatRouter [:convert "${sanitize(routerID)}" to=url]
  :do { /tool fetch url="${PUBLIC_BASE_URL}/api/zero-touch/heartbeat" http-method=post http-header-field="Content-Type:application/x-www-form-urlencoded" http-data=("credential=" . [:convert $hbHeartbeatCredential to=url] . "&router_id=" . $hbHeartbeatRouter . "&setup_complete=1") mode=https keep-result=no check-certificate=yes } on-error={}
} comment="HotBando heartbeat v2"
:local hbHeartbeatRouter [:convert "${sanitize(routerID)}" to=url]
:local hbHeartbeatCredential "${sanitize(credentials.heartbeatToken)}"
:do { /tool fetch url="${PUBLIC_BASE_URL}/api/zero-touch/heartbeat" http-method=post http-header-field="Content-Type:application/x-www-form-urlencoded" http-data=("credential=" . [:convert $hbHeartbeatCredential to=url] . "&router_id=" . $hbHeartbeatRouter . "&setup_complete=1") mode=https keep-result=no check-certificate=yes } on-error={ :put "Configuration commands completed; server will mark online after a fresh WireGuard handshake." }

:put "============================================="
:put "HotBando configuration script reached its final step. Online status awaits server handshake verification."
:put "Router: ${routerID}  WG IP: ${assignedIp}"
:put "SSID: ${sanitize(ssid)}"
:put "============================================="
`;
}

function generateProvisioningPackage(payload, configMacKey) {
    if (typeof payload !== 'string' || typeof configMacKey !== 'string' || !/^[0-9a-f]{64}$/i.test(configMacKey)) {
        throw new Error('A valid per-router configuration integrity key and payload are required');
    }
    const payloadDigest = crypto.createHash('sha512').update(payload, 'utf8').digest('hex');
    // Fixed-length inner digest avoids raw secret-prefix SHA-512 length-extension.
    // RouterOS 7.19 can compute SHA-512 in its scripting language.
    const mac = crypto.createHash('sha512')
        .update(`HotBando-Provisioning-v1:${configMacKey}:${payloadDigest}`, 'utf8').digest('hex');
    return `# HB-PROVISIONING-V1\n# HB-MAC ${mac}\n${payload}`;
}

module.exports = {
    registerRouter,
    connectRouter,
    provisionRouter,
    generateProvisionScript,
    generateBootstrapScript,
    generateWaitScript,
    generateProvisioningPackage
};
