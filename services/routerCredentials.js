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
        return { routerId, scope, setupStatus: credential.setup_status, configMacKey: decrypt(credential.config_mac_key_encrypted), generation: Number(credential.generation) };
    }
    if (!credential.pending_expires_at || new Date(credential.pending_expires_at).getTime() <= Date.now() ||
        !safeSecretEqual(supplied, String(credential[mapping.pending] || ''))) return null;

    const [promoted] = await db.execute(
        `WITH promoted AS (
             UPDATE router_credentials SET
                 heartbeat_token_hash = pending_heartbeat_token_hash,
                 heartbeat_token_encrypted = pending_heartbeat_token_encrypted,
                 poll_token_hash = pending_poll_token_hash,
                 poll_token_encrypted = pending_poll_token_encrypted,
                 management_token_hash = pending_management_token_hash,
                 management_token_encrypted = pending_management_token_encrypted,
                 config_mac_key_encrypted = pending_config_mac_key_encrypted,
                 pending_heartbeat_token_hash = NULL,
                 pending_heartbeat_token_encrypted = NULL,
                 pending_poll_token_hash = NULL,
                 pending_poll_token_encrypted = NULL,
                 pending_management_token_hash = NULL,
                 pending_management_token_encrypted = NULL,
                 pending_config_mac_key_encrypted = NULL,
                 pending_expires_at = NULL,
                 generation = generation + 1,
                 rotated_at = NOW()
             WHERE router_id = ? AND ${mapping.pending} = ? AND pending_expires_at > NOW() AND revoked_at IS NULL
             RETURNING *
         ) SELECT p.*, m.setup_status, m.status FROM promoted p
           JOIN mikrotiks m ON m.router_id = p.router_id`, [routerId, supplied]
    );
    credential = promoted[0];
    if (!credential) return null;
    return { routerId, scope, setupStatus: credential.setup_status, configMacKey: decrypt(credential.config_mac_key_encrypted), generation: Number(credential.generation) };
}

async function createPendingRotation(routerId) {
    const [routers] = await db.execute(
        'SELECT router_id, serial_number, setup_status, wireguard_ip, router_name FROM mikrotiks WHERE router_id = ?', [routerId]
    );
    const router = routers[0];
    if (!router) throw new Error('Router not found');
    const credentialSet = createCredentialSet();
    const expiresAt = new Date(Date.now() + 60 * 60 * 1000);
    const [result] = await db.execute(
        `UPDATE router_credentials SET
             pending_heartbeat_token_hash = ?, pending_heartbeat_token_encrypted = ?,
             pending_poll_token_hash = ?, pending_poll_token_encrypted = ?,
             pending_management_token_hash = ?, pending_management_token_encrypted = ?,
             pending_config_mac_key_encrypted = ?, pending_expires_at = ?
         WHERE router_id = ? AND revoked_at IS NULL
           AND (pending_expires_at IS NULL OR pending_expires_at <= NOW())`,
        [hashToken(credentialSet.heartbeatToken), encrypt(credentialSet.heartbeatToken),
            hashToken(credentialSet.pollToken), encrypt(credentialSet.pollToken),
            hashToken(credentialSet.managementToken), encrypt(credentialSet.managementToken),
            encrypt(credentialSet.configMacKey), expiresAt, routerId]
    );
    if (!Number(result?.affectedRows ?? result?.rowCount ?? 0)) throw new Error('Router credentials have not been initialized');
    return { credentialSet, expiresAt, router };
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

module.exports = { SCOPES, createCredentialSet, insertCredentialSet, findRouterCredential, getRouterCredentialSet, createPendingRotation, revokeCredentials };
