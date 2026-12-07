'use strict';

const crypto = require('crypto');
const https = require('https');
const { URL } = require('url');

const MAX_RESPONSE_BYTES = 1024 * 1024;
const TIMEOUT_MS = Math.max(1000, Math.min(Number(process.env.WG_HOST_AGENT_TIMEOUT_MS) || 10000, 30000));

function hostAgentConfig() {
    const rawUrl = String(process.env.WG_HOST_AGENT_URL || '').trim();
    const secret = String(process.env.WG_HOST_AGENT_HMAC_SECRET || '').trim();
    if (!rawUrl || !secret) throw new Error('Remote WireGuard host agent is not configured (WG_HOST_AGENT_URL and WG_HOST_AGENT_HMAC_SECRET are required)');
    const url = new URL(rawUrl);
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || url.pathname !== '/') {
        throw new Error('WG_HOST_AGENT_URL must be an HTTPS origin without credentials, query, or fragment');
    }
    if (Buffer.byteLength(secret) < 32) throw new Error('WG_HOST_AGENT_HMAC_SECRET must contain at least 32 bytes');
    return { url, secret };
}

function signedHeaders(secret, method, pathname, body) {
    const timestamp = String(Math.floor(Date.now() / 1000));
    const nonce = crypto.randomBytes(24).toString('hex');
    const digest = crypto.createHash('sha256').update(body).digest('hex');
    const canonical = `${timestamp}\n${nonce}\n${method}\n${pathname}\n${digest}`;
    const signature = crypto.createHmac('sha256', secret).update(canonical).digest('hex');
    return { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body),
        'x-hotbando-timestamp': timestamp, 'x-hotbando-nonce': nonce, 'x-hotbando-signature': signature };
}

function request(operation, payload = {}) {
    const { url, secret } = hostAgentConfig();
    const pathname = `/v1/${operation}`;
    const body = JSON.stringify(payload);
    const headers = signedHeaders(secret, 'POST', pathname, body);
    return new Promise((resolve, reject) => {
        const req = https.request(new URL(pathname, url), { method: 'POST', headers, timeout: TIMEOUT_MS }, res => {
            const chunks = [];
            let bytes = 0;
            res.on('data', chunk => {
                bytes += chunk.length;
                if (bytes > MAX_RESPONSE_BYTES) req.destroy(new Error('WireGuard host agent response exceeded size limit'));
                else chunks.push(chunk);
            });
            res.on('end', () => {
                let parsed;
                try { parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
                catch (_) { return reject(new Error(`WireGuard host agent returned invalid JSON (HTTP ${res.statusCode})`)); }
                if (res.statusCode < 200 || res.statusCode >= 300 || parsed.success !== true) {
                    const error = new Error(parsed.message || `WireGuard host agent request failed (HTTP ${res.statusCode})`);
                    error.code = parsed.error_code || parsed.code || 'WG_HOST_AGENT_REJECTED';
                    error.errorId = parsed.error_id || null;
                    error.requestId = parsed.request_id || null;
                    error.operation = parsed.operation || null;
                    error.stage = parsed.stage || parsed.failed_stage || null;
                    error.timestamp = parsed.timestamp || null;
                    error.diagnostic = parsed.diagnostic && typeof parsed.diagnostic === 'object' ? parsed.diagnostic : null;
                    if (error.errorId) error.message = `${error.errorId}: ${error.message}`;
                    return reject(error);
                }
                resolve(parsed);
            });
        });
        req.on('timeout', () => req.destroy(new Error('WireGuard host agent request timed out')));
        req.on('error', error => reject(new Error(`WireGuard host agent unavailable: ${error.message}`)));
        req.end(body);
    });
}

module.exports = { request, hostAgentConfig, signedHeaders };
