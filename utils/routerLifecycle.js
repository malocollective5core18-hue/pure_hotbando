/**
 * Router lifecycle / telemetry interpretation from independent heartbeat and tunnel evidence.
 *
 * The existing database uses:
 *   status       ENUM('online','offline','maintenance','error')
 *   setup_status VARCHAR(20) / ENUM('pending','configuring','configured','failed')
 *
 * This module introduces a CLEAR INTERNAL vocabulary (registered,
 * configuring, awaiting_connection, verifying, configured, online, degraded,
 * offline, failed, unknown) WITHOUT writing these values to the database.
 *
 * A persisted status value is never treated as reachability evidence.
 */

const HEARTBEAT_MAX_AGE_MS = 2 * 60 * 1000;
const HANDSHAKE_MAX_AGE_MS = 180 * 1000;
// Fallback for callers without a DB-computed age. The fleet endpoint supplies
// heartbeat_age_seconds and does not use this legacy timezone allowance.
const LEGACY_CLOCK_SKEW_TOLERANCE_MS = 3 * 60 * 60 * 1000;

const LIFECYCLE_STATES = Object.freeze([
    'registered', 'configuring', 'awaiting_connection', 'verifying',
    'configured', 'online', 'degraded', 'offline', 'failed', 'unknown'
]);

/** Map an internal state onto values the current schema/frontend already know. */
function toDatabaseState(state) {
    const map = {
        registered: { status: 'offline', setup_status: 'pending' },
        configuring: { status: 'offline', setup_status: 'configuring' },
        awaiting_connection: { status: 'offline', setup_status: 'configuring' },
        verifying: { status: 'offline', setup_status: 'configuring' },
        configured: { status: 'offline', setup_status: 'configured' },
        online: { status: 'online', setup_status: 'configured' },
        degraded: { status: 'error', setup_status: 'configured' },
        offline: { status: 'offline', setup_status: 'configured' },
        failed: { status: 'error', setup_status: 'failed' },
        unknown: { status: 'offline', setup_status: 'configured' }
    };
    return map[state] || map.offline;
}

/** Convert a DB DATETIME / Date / epoch into milliseconds, or NaN. */
function toEpochMs(value) {
    if (value === null || value === undefined || value === '') return NaN;
    if (value instanceof Date) return value.getTime();
    if (typeof value === 'number') return value;
    const text = String(value).trim().replace(' ', 'T');
    return Date.parse(/[zZ]|[+-]\d\d:?\d\d$/.test(text) ? text : text + 'Z');
}

function isFreshHeartbeat(lastSeen, { now = Date.now(), maxAgeMs = HEARTBEAT_MAX_AGE_MS, heartbeatAgeSeconds } = {}) {
    // PostgreSQL computes this age in the same session that writes the
    // timezone-less TIMESTAMP, avoiding host timezone parsing differences.
    if (heartbeatAgeSeconds !== undefined && heartbeatAgeSeconds !== null && heartbeatAgeSeconds !== '') {
        const ageSeconds = Number(heartbeatAgeSeconds);
        return Number.isFinite(ageSeconds) && ageSeconds >= 0 && ageSeconds * 1000 <= maxAgeMs;
    }
    const seen = toEpochMs(lastSeen);
    if (!Number.isFinite(seen)) return false;
    const age = now - seen;
    if (age < 0) return Math.abs(age) <= LEGACY_CLOCK_SKEW_TOLERANCE_MS;
    return age >= 0 && age <= maxAgeMs;
}

/** Report the router's authenticated HTTPS path to HotBando independently of its VPN tunnel. */
function deriveInternetStatus({ last_heartbeat_at, heartbeat_age_seconds, now = Date.now() } = {}) {
    if (isFreshHeartbeat(last_heartbeat_at, { now, heartbeatAgeSeconds: heartbeat_age_seconds })) return 'online';
    if (Number.isFinite(toEpochMs(last_heartbeat_at))) return 'offline';
    return 'unknown';
}

/** WireGuard status file stores epoch seconds with 0 meaning "never". */
function isFreshHandshake(handshakeEpochSeconds, { now = Date.now(), maxAgeMs = HANDSHAKE_MAX_AGE_MS } = {}) {
    const seconds = Number(handshakeEpochSeconds);
    if (!Number.isFinite(seconds) || seconds <= 0) return false;
    const age = now - seconds * 1000;
    return age >= 0 && age <= maxAgeMs;
}

/**
 * Derive the internal lifecycle state from observable data.
 * A configured router is online only with fresh heartbeat and handshake data.
 */
function deriveOperationalState({
    status,
    setup_status,
    last_heartbeat_at,
    heartbeat_age_seconds,
    handshakeEpochSeconds = null,
    vpnRunning = null,
    now = Date.now()
} = {}) {
    const context = { now, heartbeatAgeSeconds: heartbeat_age_seconds };

    if (setup_status === 'failed') return 'failed';

    if (setup_status === 'pending') return 'registered';
    if (setup_status === 'configuring') {
        if (!isFreshHeartbeat(last_heartbeat_at, context)) return 'awaiting_connection';
        return 'verifying';
    }

    // Configured routers are ONLINE only when both independent signals are
    // current. `status` is deliberately ignored: it is a persisted summary.
    const heartbeatObserved = Number.isFinite(toEpochMs(last_heartbeat_at));
    const heartbeatFresh = isFreshHeartbeat(last_heartbeat_at, context);
    const handshakeObserved = handshakeEpochSeconds !== null && handshakeEpochSeconds !== undefined;
    const handshakeFresh = handshakeObserved && isFreshHandshake(handshakeEpochSeconds, context);
    if (heartbeatFresh && handshakeFresh) return 'online';
    if (heartbeatFresh || handshakeFresh) return 'degraded';

    // If runtime WireGuard state is unavailable and there is no heartbeat,
    // there is not enough evidence to call the router offline.
    const runtimeObserved = vpnRunning === true || vpnRunning === false;
    if (!runtimeObserved && (!heartbeatObserved || !handshakeObserved)) return 'unknown';
    if (heartbeatObserved || handshakeObserved || vpnRunning === false) return 'offline';
    return 'unknown';
}

/**
 * Guard for promoting a router to ONLINE. Requires a configured router, a
 * recent heartbeat, and a recent WireGuard handshake.
 */
function canPromoteToOnline({
    setup_status,
    last_heartbeat_at,
    heartbeat_age_seconds,
    handshakeEpochSeconds = null,
    vpnRunning = null,
    now = Date.now()
} = {}) {
    if (setup_status !== 'configured') return false;
    if (!isFreshHeartbeat(last_heartbeat_at, { now, heartbeatAgeSeconds: heartbeat_age_seconds })) return false;
    if (handshakeEpochSeconds === null || handshakeEpochSeconds === undefined) return false;
    return isFreshHandshake(handshakeEpochSeconds, { now });
}

module.exports = {
    LIFECYCLE_STATES,
    HEARTBEAT_MAX_AGE_MS,
    HANDSHAKE_MAX_AGE_MS,
    toDatabaseState,
    toEpochMs,
    isFreshHeartbeat,
    deriveInternetStatus,
    isFreshHandshake,
    deriveOperationalState,
    canPromoteToOnline
};
