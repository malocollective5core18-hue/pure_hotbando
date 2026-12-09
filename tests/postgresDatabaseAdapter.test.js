jest.mock('pg', () => ({
    Pool: class {
        on() {}
        query() { return Promise.resolve({ rows: [] }); }
        connect() { return Promise.resolve({ query: jest.fn(), release: jest.fn() }); }
        end() { return Promise.resolve(); }
    }
}));

const database = require('../config/database');
const { rewriteSql, resolveSslOptions, resolveConnectionString } = database;

describe('PostgreSQL SQL compatibility adapter', () => {
    test('enables encrypted PostgreSQL connections when DB_SSLMODE=require', () => {
        expect(resolveSslOptions({ DB_SSLMODE: 'require' })).toEqual({ rejectUnauthorized: true });
        expect(resolveSslOptions({ DB_SSLMODE: 'disable' })).toBeUndefined();
        expect(resolveSslOptions({ DB_SSL: 'true' })).toEqual({ rejectUnauthorized: true });
        expect(resolveSslOptions({ DB_SSLMODE: 'require', DB_SSL_REJECT_UNAUTHORIZED: 'false' }))
            .toEqual({ rejectUnauthorized: false });
    });

    test('maps Supabase sslmode=require to node-postgres libpq-compatible semantics', () => {
        const normalized = new URL(resolveConnectionString({
            DATABASE_URL: 'postgresql://postgres.example:secret@aws-0-region.pooler.supabase.com:5432/postgres',
            DB_SSLMODE: 'require'
        }));
        expect(normalized.searchParams.get('sslmode')).toBe('require');
        expect(normalized.searchParams.get('uselibpqcompat')).toBe('true');
        const explicit = new URL(resolveConnectionString({
            DATABASE_URL: 'postgresql://postgres.example:secret@aws-0-region.pooler.supabase.com:5432/postgres?sslmode=verify-full'
        }));
        expect(explicit.searchParams.get('sslmode')).toBe('verify-full');
        expect(explicit.searchParams.has('uselibpqcompat')).toBe(false);
    });

    test('converts placeholders and MySQL date/null functions without touching quoted text', () => {
        const q = rewriteSql("SELECT IFNULL(name, 'NOW(?)'), DATE_SUB(NOW(), INTERVAL ? DAY) FROM users WHERE id = ?", [2, 9]);
        expect(q.text).toBe("SELECT COALESCE(name, 'NOW(?)'), (CURRENT_TIMESTAMP - ($1 * INTERVAL '1 day')) FROM users WHERE id = $2");
        expect(q.values).toEqual([2, 9]);
    });

    test('expands mysql2 object-form insert and update statements safely', () => {
        expect(rewriteSql('INSERT INTO campaigns SET ?', [{ title: 'Launch', active: 1 }])).toEqual({
            text: 'INSERT INTO campaigns (title, active) VALUES ($1, $2) RETURNING id',
            values: ['Launch', 1]
        });
        expect(rewriteSql('UPDATE campaigns SET ? WHERE id = ?', [{ active: 1, title: 'Launch' }, 8])).toEqual({
            text: 'UPDATE campaigns SET active = $1, title = $2 WHERE id = $3',
            values: [1, 'Launch', 8]
        });
    });

    test('supports ignore inserts and rejects ambiguous MySQL upserts', () => {
        expect(rewriteSql('INSERT IGNORE INTO sessions (session_id) VALUES (?)', ['sid']).text)
            .toBe('INSERT INTO sessions (session_id) VALUES ($1) ON CONFLICT DO NOTHING RETURNING id');
        expect(() => rewriteSql('INSERT INTO t (id) VALUES (?) ON DUPLICATE KEY UPDATE id = VALUES(id)', [1]))
            .toThrow(/explicit PostgreSQL ON CONFLICT/);
    });

    test('does not append a nonexistent id return column to router credential inserts', () => {
        const q = rewriteSql(
            `INSERT INTO router_credentials
             (router_id, heartbeat_token_hash, heartbeat_token_encrypted, poll_token_hash, poll_token_encrypted,
              management_token_hash, management_token_encrypted, config_mac_key_encrypted)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING router_id`,
            ['router-1', 'h1', 'e1', 'h2', 'e2', 'h3', 'e3', 'e4']
        );

        expect(q.text).toMatch(/VALUES \(\$1, \$2, \$3, \$4, \$5, \$6, \$7, \$8\) RETURNING router_id$/);
        expect(q.text).not.toMatch(/RETURNING id\s*$/);
        expect(q.values[0]).toBe('router-1');
    });

    test('quotes MySQL router credential column named user for PostgreSQL', () => {
        expect(rewriteSql('UPDATE mikrotiks SET user = ? WHERE id = ?', ['router-admin', 3]).text)
            .toMatch(/^UPDATE mikrotiks SET "user"\s*= \$1 WHERE id = \$2$/);
    });

    test('preserves SELECT delimiters after quoting user and keeps explicit RouterOS credential aliases', async () => {
        const routerId = 'HB-SYNTHETIC';
        const plainSql = 'SELECT router_id, user, password, port, wireguard_ip, wireguard_public_key FROM mikrotiks WHERE router_id = ?';
        expect(rewriteSql(plainSql, [routerId]).text).toBe(
            'SELECT router_id, "user", password, port, wireguard_ip, wireguard_public_key FROM mikrotiks WHERE router_id = $1'
        );

        const sql = 'SELECT router_id, user AS routeros_username, password AS routeros_password, port, wireguard_ip, wireguard_public_key FROM public.mikrotiks WHERE router_id = ?';
        const expectedText = 'SELECT router_id, "user" AS routeros_username, password AS routeros_password, port, wireguard_ip, wireguard_public_key FROM public.mikrotiks WHERE router_id = $1';
        const rows = [{ router_id: routerId, routeros_username: 'synthetic-user', routeros_password: 'synthetic-ciphertext' }];
        database.pool.query = jest.fn().mockResolvedValue({
            rows,
            fields: [{ name: 'router_id' }, { name: 'routeros_username' }, { name: 'routeros_password' }],
            rowCount: 1,
            command: 'SELECT'
        });

        const result = await database.execute(sql, [routerId]);

        expect(database.pool.query).toHaveBeenCalledWith(expectedText, [routerId]);
        expect(result[0]).toEqual(rows);
        expect(Object.keys(result[0][0])).toEqual(['router_id', 'routeros_username', 'routeros_password']);
    });

    test('converts JSON extraction, IF, and timestamp differences', () => {
        const q = rewriteSql("SELECT JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.value')), IF(active = 1, 'yes', 'no'), TIMESTAMPDIFF(MINUTE, started_at, NOW()) FROM t");
        expect(q.text).toContain("payload::jsonb #>> '{data,value}'");
        expect(q.text).toContain("CASE WHEN active = 1 THEN 'yes' ELSE 'no' END");
        expect(q.text).toContain('TRUNC(EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - started_at)) / 60)::bigint');
    });

    test('converts JSON containment, MySQL date formatting, and Unix time', () => {
        const q = rewriteSql("SELECT JSON_CONTAINS(target_locations, ?), DATE_FORMAT(created_at, '%Y-%m-%d %H:%i'), UNIX_TIMESTAMP() FROM campaigns", ['12']);
        expect(q.text).toContain('target_locations @> ($1)::jsonb');
        expect(q.text).toContain("TO_CHAR(created_at, 'YYYY-MM-DD HH24:MI')");
        expect(q.text).toContain('EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::bigint');
    });

    test('returns actual rows for a data-modifying CTE with UPDATE RETURNING', async () => {
        const rows = [{ session_id: 'session-1', preparation_verified_at: new Date('2026-12-06T00:00:00Z') }];
        const fields = [{ name: 'session_id' }, { name: 'preparation_verified_at' }];
        database.pool.query = jest.fn().mockResolvedValue({ rows, fields, rowCount: 1, command: 'SELECT' });

        const result = await database.execute(
            `WITH verified AS (
                 UPDATE router_provisioning_sessions SET preparation_verified_at = NOW()
                 WHERE session_id = ? RETURNING session_id, preparation_verified_at
             ) SELECT session_id, preparation_verified_at FROM verified`,
            ['session-1']
        );

        expect(database.pool.query).toHaveBeenCalledWith(expect.stringMatching(/^WITH verified AS/i), ['session-1']);
        expect(result).toEqual([rows, fields]);
    });
});
