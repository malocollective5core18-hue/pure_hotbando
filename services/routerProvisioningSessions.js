const crypto = require('crypto');
const db = require('../config/database');
const { normalizeSerial } = require('../utils/routerIdentity');
const logger = require('../utils/logger');

const SESSION_TTL_MS = 15 * 60 * 1000;
const GENERIC_INVALID_SESSION = 'Provisioning credential is invalid, expired, revoked, or already used';

function hashToken(value) {
    return crypto.createHash('sha256').update(String(value), 'utf8').digest('hex');
}

function validOwnerId(value) {
    const id = Number(value);
    if (!Number.isSafeInteger(id) || id <= 0) throw new TypeError('Authenticated owner is required');
    return id;
}

function validateTargetSerial(serial) {
    const normalized = normalizeSerial(serial);
    if (!normalized) throw new TypeError('A target router serial number is required');
    return normalized;
}

async function createSession({ ownerId, serialNumber, routerId = null, requestId = null }) {
    const owner = validOwnerId(ownerId);
    const serial = validateTargetSerial(serialNumber);
    const sessionId = crypto.randomUUID();
    const secret = crypto.randomBytes(32).toString('base64url');
    const expiresAt = new Date(Date.now() + SESSION_TTL_MS);
    let connection;
    let operation = 'acquire_database_connection';
    try {
        connection = await db.getConnection();
        operation = 'begin_transaction';
        await connection.beginTransaction();
        let targetRouterId = routerId;
        if (routerId) {
            operation = 'lookup_target_router';
            const [matches] = await connection.execute(
                'SELECT router_id, serial_number, setup_status FROM mikrotiks WHERE router_id = ? FOR UPDATE', [routerId]
            );
            if (!matches[0] || normalizeSerial(matches[0].serial_number) !== serial) {
                throw new Error(GENERIC_INVALID_SESSION);
            }
            if (!['pending', 'failed'].includes(matches[0].setup_status)) {
                throw new Error('This router already has an active enrollment; use credential rotation instead');
            }
            operation = 'lookup_router_credentials';
            const [credentialRows] = await connection.execute(
                'SELECT revoked_at FROM router_credentials WHERE router_id = ? FOR UPDATE', [routerId]
            );
            if (credentialRows[0] && !credentialRows[0].revoked_at) {
                throw new Error('This router already has active credentials; use credential rotation instead');
            }
        } else {
            operation = 'lookup_router_by_serial';
            const [matches] = await connection.execute(
                `SELECT m.router_id, m.serial_number, m.setup_status, c.router_id AS credential_router_id, c.revoked_at
                 FROM mikrotiks m LEFT JOIN router_credentials c ON c.router_id = m.router_id
                 WHERE UPPER(REGEXP_REPLACE(m.serial_number, '[^A-Za-z0-9_-]', '', 'g')) = ?
                 LIMIT 2 FOR UPDATE OF m`, [serial]
            );
            if (matches.length > 1) throw new Error('Router serial identity is ambiguous; resolve the duplicate records before enrollment');
            if (matches[0]) {
                if (!['pending', 'failed'].includes(matches[0].setup_status) || (matches[0].credential_router_id && !matches[0].revoked_at)) {
                    throw new Error('This router is already enrolled; use credential rotation instead');
                }
                targetRouterId = matches[0].router_id;
            }
        }
        operation = 'expire_prior_sessions';
        await connection.execute(
            `UPDATE router_provisioning_sessions
             SET state = CASE WHEN expires_at <= NOW() THEN 'expired' ELSE 'revoked' END,
                 revoked_at = CASE WHEN expires_at <= NOW() THEN revoked_at ELSE NOW() END
             WHERE target_serial_normalized = ? AND state = 'issued'`, [serial]
        );
        operation = 'insert_provisioning_session';
        await connection.execute(
            `INSERT INTO router_provisioning_sessions
             (session_id, owner_user_id, target_router_id, target_serial_normalized, secret_hash, state, expires_at)
             VALUES (?, ?, ?, ?, ?, 'issued', ?) RETURNING session_id`,
            [sessionId, owner, targetRouterId, serial, hashToken(secret), expiresAt]
        );
        operation = 'commit_transaction';
        await connection.commit();
        return { sessionId, secret, serialNumber: serial, routerId: targetRouterId, createdAt: new Date(), expiresAt };
    } catch (error) {
        error.operation = error.operation || operation;
        logger.error('Router enrollment session service failed', {
            requestId,
            operation,
            message: error.message,
            code: error.code,
            detail: error.detail,
            hint: error.hint,
            table: error.table,
            column: error.column,
            constraint: error.constraint,
            stack: error.stack
        });
        if (connection) {
            try { await connection.rollback(); } catch (rollbackError) {
                logger.error('Router enrollment transaction rollback failed', {
                    requestId, operation: 'rollback_transaction', message: rollbackError.message,
                    code: rollbackError.code, stack: rollbackError.stack
                });
            }
        }
        if (error.code === '23505') throw new Error('An enrollment for this router was generated concurrently; refresh and try again');
        throw error;
    } finally {
        if (connection) connection.release();
    }
}

async function withConsumedSession({ secret, serialNumber, routerId = null }, work) {
    const serial = validateTargetSerial(serialNumber);
    if (typeof secret !== 'string' || secret.length < 40 || secret.length > 128) {
        throw new Error(GENERIC_INVALID_SESSION);
    }
    const connection = await db.getConnection();
    try {
        await connection.beginTransaction();
        const [rows] = await connection.execute(
            `WITH consumed AS (
                 UPDATE router_provisioning_sessions
                 SET state = 'consumed', consumed_at = NOW()
                 WHERE secret_hash = ? AND target_serial_normalized = ? AND state = 'issued'
                   AND revoked_at IS NULL AND expires_at > NOW()
                   AND (target_router_id IS NULL OR target_router_id = ?)
                 RETURNING session_id, owner_user_id, target_router_id, target_serial_normalized
             ) SELECT * FROM consumed`,
            [hashToken(secret), serial, routerId]
        );
        const session = rows[0];
        if (!session) throw new Error(GENERIC_INVALID_SESSION);
        const result = await work({ connection, session });
        await connection.execute(
            'UPDATE router_provisioning_sessions SET router_id = ? WHERE session_id = ?',
            [result.router.router_id, session.session_id]
        );
        await connection.commit();
        return result;
    } catch (error) {
        try { await connection.rollback(); } catch (_) {}
        throw error;
    } finally {
        connection.release();
    }
}

async function markSessionFailed(sessionId) {
    await db.execute(
        `UPDATE router_provisioning_sessions SET state = 'failed', failed_at = NOW()
         WHERE session_id = ? AND state = 'consumed'`, [sessionId]
    );
}

async function listSessions({ ownerId, isSuperAdmin = false, limit = 50 }) {
    const owner = validOwnerId(ownerId);
    const max = Math.max(1, Math.min(Number(limit) || 50, 100));
    const [rows] = await db.execute(
        `SELECT session_id, owner_user_id, target_router_id, target_serial_normalized,
                CASE WHEN state = 'issued' AND expires_at <= NOW() THEN 'expired' ELSE state END AS state,
                created_at, expires_at, consumed_at, revoked_at, failed_at, router_id
         FROM router_provisioning_sessions
         WHERE (? = TRUE OR owner_user_id = ?)
         ORDER BY created_at DESC LIMIT ?`, [!!isSuperAdmin, owner, max]
    );
    return rows;
}

async function revokeSession({ sessionId, ownerId, isSuperAdmin = false }) {
    const owner = validOwnerId(ownerId);
    const [result] = await db.execute(
        `UPDATE router_provisioning_sessions SET state = 'revoked', revoked_at = NOW()
         WHERE session_id = ? AND state = 'issued' AND (? = TRUE OR owner_user_id = ?)`,
        [sessionId, !!isSuperAdmin, owner]
    );
    return Number(result?.affectedRows ?? result?.rowCount ?? 0) > 0;
}

module.exports = {
    createSession,
    withConsumedSession,
    markSessionFailed,
    listSessions,
    revokeSession,
    hashToken,
    validateTargetSerial,
    GENERIC_INVALID_SESSION,
    SESSION_TTL_MS
};
