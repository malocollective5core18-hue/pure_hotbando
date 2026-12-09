const crypto = require('crypto');
const db = require('../config/database');
const { encrypt, decrypt } = require('../utils/encryption');
const { hashToken } = require('./routerProvisioningSessions');
const { safeSecretEqual } = require('../utils/secretComparison');

const SCOPES = Object.freeze({
    heartbeat: { current: 'heartbeat_token_hash', pending: 'pending_heartbeat_token_hash' },
    poll: { current: 'poll_token_hash', pending: 'pending_poll_token_hash' },
    management: { current: 'management_token_hash', pending: 'pending_management_token_hash' }
});

function createCredentialSet() {
    return {
        heartbeatToken: crypto.randomBytes(32).toString('base64url'),
        pollToken: crypto.randomBytes(32).toString('base64url'),
        managementToken: crypto.randomBytes(32).toString('base64url'),
        configMacKey: crypto.randomBytes(32).toString('hex')
    };
}

async function insertCredentialSet(connection, routerId, set) {
    await connection.execute(
        `INSERT INTO router_credentials
         (router_id, heartbeat_token_hash, heartbeat_token_encrypted, poll_token_hash, poll_token_encrypted,
          management_token_hash, management_token_encrypted, config_mac_key_encrypted)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING router_id`,
        [routerId, hashToken(set.heartbeatToken), encrypt(set.heartbeatToken), hashToken(set.pollToken), encrypt(set.pollToken),
            hashToken(set.managementToken), encrypt(set.managementToken), encrypt(set.configMacKey)]
    );
}

async function findRouterCredential(routerId, scope, token) {
    const mapping = SCOPES[scope];
    if (!mapping || typeof token !== 'string' || token.length < 40 || token.length > 128) return null;
    const [rows] = await db.execute(
        `SELECT c.*, m.setup_status, m.status FROM router_credentials c
         JOIN mikrotiks m ON m.router_id = c.router_id
         WHERE c.router_id = ? AND c.revoked_at IS NULL`, [routerId]
    );
    let credential = rows[0];
    if (!credential) return null;
    const supplied = hashToken(token);
    if (safeSecretEqual(supplied, String(credential[mapping.current] || ''))) {
        return { routerId, scope, credentialKind: 'current', setupStatus: credential.setup_status, configMacKey: decrypt(credential.config_mac_key_encrypted), generation: Number(credential.generation) };
    }
    if (!credential.pending_expires_at || new Date(credential.pending_expires_at).getTime() <= Date.now() ||
        !safeSecretEqual(supplied, String(credential[mapping.pending] || ''))) return null;

    // A staged token may authenticate refresh operations, but authentication
    // alone must never retire the currently working credential set.
    return { routerId, scope, credentialKind: 'pending', setupStatus: credential.setup_status, configMacKey: decrypt(credential.pending_config_mac_key_encrypted), generation: Number(credential.generation) };
}

async function createPendingRotation(routerId) {
    const connection = await db.getConnection();
    try {
        await connection.beginTransaction();
        const [routers] = await connection.execute(
            `SELECT m.router_id, m.serial_number, m.setup_status, m.wireguard_ip, m.router_name,
                    c.pending_heartbeat_token_encrypted, c.pending_poll_token_encrypted,
                    c.pending_management_token_encrypted, c.pending_config_mac_key_encrypted,
                    c.pending_expires_at, c.revoked_at
             FROM mikrotiks m JOIN router_credentials c ON c.router_id = m.router_id
             WHERE m.router_id = ? FOR UPDATE OF c`, [routerId]
        );
        const router = routers[0];
        if (!router) throw new Error('Router credentials have not been initialized');
        if (router.revoked_at) throw new Error('Router credentials are revoked');
        if (router.pending_expires_at && new Date(router.pending_expires_at).getTime() > Date.now()) {
            const existing = {
                heartbeatToken: decrypt(router.pending_heartbeat_token_encrypted),
                pollToken: decrypt(router.pending_poll_token_encrypted),
                managementToken: decrypt(router.pending_management_token_encrypted),
                configMacKey: decrypt(router.pending_config_mac_key_encrypted)
            };
            await connection.commit();
            return { credentialSet: existing, expiresAt: router.pending_expires_at, router };
        }
        const credentialSet = createCredentialSet();
        const expiresAt = new Date(Date.now() + 60 * 60 * 1000);
        await connection.execute(
            `UPDATE router_credentials SET
                 pending_heartbeat_token_hash = ?, pending_heartbeat_token_encrypted = ?,
                 pending_poll_token_hash = ?, pending_poll_token_encrypted = ?,
                 pending_management_token_hash = ?, pending_management_token_encrypted = ?,
                 pending_config_mac_key_encrypted = ?, pending_expires_at = ?, pending_verified_at = NULL
             WHERE router_id = ? AND revoked_at IS NULL`,
            [hashToken(credentialSet.heartbeatToken), encrypt(credentialSet.heartbeatToken),
                hashToken(credentialSet.pollToken), encrypt(credentialSet.pollToken),
                hashToken(credentialSet.managementToken), encrypt(credentialSet.managementToken),
                encrypt(credentialSet.configMacKey), expiresAt, routerId]
        );
        await connection.commit();
        return { credentialSet, expiresAt, router };
    } catch (error) {
        await connection.rollback();
        throw error;
    } finally {
        connection.release();
    }
}

async function getPendingRotationSet(routerId) {
    const [rows] = await db.execute(
        `SELECT pending_heartbeat_token_encrypted, pending_poll_token_encrypted,
                pending_management_token_encrypted, pending_config_mac_key_encrypted, pending_expires_at
         FROM router_credentials WHERE router_id = ? AND revoked_at IS NULL AND pending_expires_at > NOW()`, [routerId]
    );
    const row = rows[0];
    if (!row) return null;
    return {
        heartbeatToken: decrypt(row.pending_heartbeat_token_encrypted),
        pollToken: decrypt(row.pending_poll_token_encrypted),
        managementToken: decrypt(row.pending_management_token_encrypted),
        configMacKey: decrypt(row.pending_config_mac_key_encrypted),
        expiresAt: row.pending_expires_at
    };
}

async function verifyPendingRotation(routerId, tokenHash) {
    const [result] = await db.execute(
        `WITH verified AS (
           UPDATE router_credentials SET pending_verified_at = NOW()
           WHERE router_id = ? AND pending_poll_token_hash = ? AND pending_expires_at > NOW() AND revoked_at IS NULL
           RETURNING router_id
         ) SELECT router_id FROM verified`, [routerId, tokenHash]
    );
    return Boolean(result[0]);
}

async function activatePendingRotation(routerId, tokenHash) {
    const [result] = await db.execute(
        `WITH promoted AS (
           UPDATE router_credentials SET
             heartbeat_token_hash = pending_heartbeat_token_hash,
             heartbeat_token_encrypted = pending_heartbeat_token_encrypted,
             poll_token_hash = pending_poll_token_hash,
             poll_token_encrypted = pending_poll_token_encrypted,
             management_token_hash = pending_management_token_hash,
             management_token_encrypted = pending_management_token_encrypted,
             config_mac_key_encrypted = pending_config_mac_key_encrypted,
             pending_heartbeat_token_hash = NULL, pending_heartbeat_token_encrypted = NULL,
             pending_poll_token_hash = NULL, pending_poll_token_encrypted = NULL,
             pending_management_token_hash = NULL, pending_management_token_encrypted = NULL,
             pending_config_mac_key_encrypted = NULL, pending_expires_at = NULL, pending_verified_at = NULL,
             generation = generation + 1, rotated_at = NOW()
           WHERE router_id = ? AND pending_poll_token_hash = ? AND pending_verified_at IS NOT NULL
             AND pending_expires_at > NOW() AND revoked_at IS NULL
           RETURNING router_id
         ) SELECT router_id FROM promoted`, [routerId, tokenHash]
    );
    if (result[0]) return { success: true, idempotent: false };
    const [rows] = await db.execute(
        'SELECT router_id FROM router_credentials WHERE router_id = ? AND poll_token_hash = ? AND pending_expires_at IS NULL AND revoked_at IS NULL',
        [routerId, tokenHash]
    );
    // Idempotent retry after an activation response was lost or a concurrent
    // activation request committed first.
    return rows[0] ? { success: true, idempotent: true } : { success: false, idempotent: false };
}

async function getRouterCredentialSet(routerId) {
    const [rows] = await db.execute(
        `SELECT heartbeat_token_encrypted, poll_token_encrypted, management_token_encrypted,
                config_mac_key_encrypted, generation, revoked_at
         FROM router_credentials WHERE router_id = ?`, [routerId]
    );
    const row = rows[0];
    if (!row || row.revoked_at) return null;
    return {
        heartbeatToken: decrypt(row.heartbeat_token_encrypted),
        pollToken: decrypt(row.poll_token_encrypted),
        managementToken: decrypt(row.management_token_encrypted),
        configMacKey: decrypt(row.config_mac_key_encrypted),
        generation: Number(row.generation)
    };
}

async function revokeCredentials(routerId) {
    const [result] = await db.execute(
        'UPDATE router_credentials SET revoked_at = NOW() WHERE router_id = ? AND revoked_at IS NULL', [routerId]
    );
    return Number(result?.affectedRows ?? result?.rowCount ?? 0) > 0;
}

module.exports = { SCOPES, createCredentialSet, insertCredentialSet, findRouterCredential, getRouterCredentialSet, createPendingRotation, getPendingRotationSet, verifyPendingRotation, activatePendingRotation, revokeCredentials };
