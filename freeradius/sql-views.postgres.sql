-- PostgreSQL views consumed by FreeRADIUS and the HotBando dashboards.
CREATE INDEX IF NOT EXISTS users_idx_radius_phone ON users (phone_number);
CREATE INDEX IF NOT EXISTS users_idx_radius_active ON users (role, is_active, phone_number);
CREATE INDEX IF NOT EXISTS users_idx_radius_expiry ON users (usage_until);
CREATE INDEX IF NOT EXISTS users_idx_radius_freebytes ON users (free_bytes);
CREATE INDEX IF NOT EXISTS user_connection_logs_idx_radius_session ON user_connection_logs (user_id, "timestamp");

CREATE OR REPLACE VIEW radius_radcheck AS
SELECT u.id, u.phone_number AS username, 'Crypt-Password'::text AS attribute,
       ':='::text AS op, u.password AS value
FROM users u
WHERE u.role = 'customer' AND u.is_active = 1
  AND ((u.usage_until > NOW() AND (u.paid_data_limit_bytes = 0 OR u.paid_bytes_remaining > 0)) OR u.free_bytes > 0);

CREATE OR REPLACE VIEW radius_radreply AS
SELECT u.id, u.phone_number AS username, 'Mikrotik-Rate-Limit'::text AS attribute,
       ':='::text AS op,
       CASE WHEN u.usage_until > NOW() THEN '10M/10M 1M/1M 5000/5000' ELSE '2M/2M 512K/512K 2000/2000' END AS value
FROM users u
WHERE u.role = 'customer' AND u.is_active = 1
  AND ((u.usage_until > NOW() AND (u.paid_data_limit_bytes = 0 OR u.paid_bytes_remaining > 0)) OR u.free_bytes > 0)
UNION ALL
SELECT u.id, u.phone_number, 'Session-Timeout', ':=',
       GREATEST(TRUNC(EXTRACT(EPOCH FROM (u.usage_until - NOW()))), 0)::text
FROM users u WHERE u.role = 'customer' AND u.is_active = 1 AND u.usage_until > NOW()
  AND (u.paid_data_limit_bytes = 0 OR u.paid_bytes_remaining > 0)
UNION ALL
SELECT u.id, u.phone_number, 'Mikrotik-Total-Limit', ':=', u.paid_bytes_remaining::text
FROM users u WHERE u.role = 'customer' AND u.is_active = 1 AND u.usage_until > NOW()
  AND u.paid_data_limit_bytes > 0 AND u.paid_bytes_remaining > 0
UNION ALL
SELECT u.id, u.phone_number, 'Mikrotik-Total-Limit', ':=', u.free_bytes::text
FROM users u WHERE u.role = 'customer' AND u.is_active = 1 AND u.free_bytes > 0
  AND (u.usage_until IS NULL OR u.usage_until <= NOW() OR (u.paid_data_limit_bytes > 0 AND u.paid_bytes_remaining <= 0));

CREATE OR REPLACE VIEW radius_radacct AS
SELECT l.id AS radacctid,
       COALESCE(u.phone_number, CONCAT('mac-', REPLACE(l.mac_address, ':', ''))) AS username,
       l."timestamp" AS acctstarttime, NULL::timestamp AS acctstoptime,
       l.session_duration AS acctsessiontime, COALESCE(l.bytes_uploaded, 0) AS acctinputoctets,
       COALESCE(l.bytes_downloaded, 0) AS acctoutputoctets, l.mac_address AS callingstationid,
       CONCAT('router-', l.router_id) AS nasipaddress, 'HotBando-WiFi' AS servicetype,
       CONCAT('hb-', l.id) AS acctsessionid,
       CASE l.action WHEN 'connect' THEN '' WHEN 'disconnect' THEN 'User-Request' ELSE l.action END AS acctterminatecause
FROM user_connection_logs l LEFT JOIN users u ON l.user_id = u.id;

CREATE OR REPLACE VIEW radius_radcheck_simple AS
SELECT u.id, u.phone_number AS username, 'Auth-Type'::text AS attribute,
       ':='::text AS op, 'PAP'::text AS value
FROM users u WHERE u.role = 'customer' AND u.is_active = 1
  AND ((u.usage_until > NOW() AND (u.paid_data_limit_bytes = 0 OR u.paid_bytes_remaining > 0)) OR u.free_bytes > 0);

CREATE OR REPLACE VIEW radius_active_sessions AS
SELECT u.phone_number, u.name, l.mac_address, l.router_id, l."timestamp" AS connected_since,
       TRUNC(EXTRACT(EPOCH FROM (NOW() - l."timestamp")))::bigint AS session_seconds,
       COALESCE(l.bytes_uploaded, 0) + COALESCE(l.bytes_downloaded, 0) AS total_bytes,
       CASE WHEN u.usage_until > NOW() THEN 'premium' WHEN u.free_bytes > 0 THEN 'free' ELSE 'expired' END AS access_type
FROM user_connection_logs l JOIN users u ON l.user_id = u.id
WHERE l.action = 'connect' AND l."timestamp" > NOW() - INTERVAL '24 hours'
ORDER BY l."timestamp" DESC;
