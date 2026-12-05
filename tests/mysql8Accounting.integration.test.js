const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const mysql = require('mysql2/promise');

const enabled = process.env.HB_MYSQL8_INTEGRATION === '1';
const integration = enabled ? describe : describe.skip;
const migrationDir = path.join(__dirname, '..', 'database', 'migrations');
const repositoryRoot = path.join(__dirname, '..');
const existingSchema = process.env.HB_MYSQL8_EXISTING_DB || null;

integration('MySQL 8.0 migration and FreeRADIUS accounting integration', () => {
    let admin;
    let dbName;
    let legacyDbName;
    const host = process.env.MYSQL8_HOST || '127.0.0.1';
    const port = Number(process.env.MYSQL8_PORT || 3306);
    const user = process.env.MYSQL8_USER || 'root';
    const password = process.env.MYSQL8_PASSWORD || '';

    function mysqlCli(database, input) {
        const args = ['--protocol=TCP', '--host', host, '--port', String(port), '--user', user, '--default-character-set=utf8mb4'];
        if (database) args.push('--database', database);
        const result = execFileSync('mysql', args, {
            input,
            encoding: 'utf8',
            env: { ...process.env, MYSQL_PWD: password }
        });
        return result;
    }

    function applyFile(database, filename) {
        mysqlCli(database, fs.readFileSync(path.join(migrationDir, filename), 'utf8'));
    }

    function runAccounting(packet) {
        const authPath = path.join(repositoryRoot, 'freeradius', 'perl', 'hotbando_auth.pl');
        const entries = Object.entries(packet).filter(([, value]) => value !== undefined)
            .map(([key, value]) => `${JSON.stringify(key)} => ${JSON.stringify(String(value))}`).join(',\n');
        const perl = `
            use strict;
            use vars qw(%RAD_REQUEST %RAD_CHECK %RAD_REPLY);
            do ${JSON.stringify(authPath)} or die $@ || $!;
            %main::RAD_REQUEST = (${entries});
            my $result = main::accounting();
            print $result;
        `;
        return Number(execFileSync('perl', ['-I' + path.join(repositoryRoot, 'freeradius', 'perl'), '-e', perl], {
            encoding: 'utf8',
            env: {
                ...process.env,
                DB_HOST: host,
                DB_PORT: String(port),
                DB_NAME: dbName,
                DB_USER: user,
                DB_PASSWORD: password
            }
        }).trim());
    }

    beforeAll(async () => {
        admin = await mysql.createConnection({ host, port, user, password, multipleStatements: true });
        if (existingSchema) {
            dbName = existingSchema;
            await admin.query(`DELETE FROM \`${dbName}\`.user_connection_logs WHERE acct_session_id = 'session-generation-test'`);
            await admin.query(`DELETE FROM \`${dbName}\`.radius_usage_sessions WHERE acct_session_id = 'session-generation-test'`);
            await admin.query(`DELETE FROM \`${dbName}\`.mikrotiks WHERE router_id = 'HB-INTEGRATION'`);
            await admin.query(`DELETE FROM \`${dbName}\`.users WHERE phone_number IN ('255700000101', '255700000102')`);
            return;
        }
        const suffix = `${process.pid}_${Date.now()}`;
        dbName = `hb_repair_${suffix}`;
        legacyDbName = `hb_legacy_${suffix}`;
        await admin.query(`CREATE DATABASE \`${dbName}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`);
        await admin.query(`CREATE DATABASE \`${legacyDbName}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`);

        mysqlCli(dbName, fs.readFileSync(path.join(repositoryRoot, 'database', 'schema.sql'), 'utf8'));
        const migrations = fs.readdirSync(migrationDir).filter(name => name.endsWith('.sql')).sort();
        for (const filename of migrations) applyFile(dbName, filename);
        for (const filename of [
            '001-business-fixes.sql',
            '20261203_add_radius_usage_sessions.sql',
            '20261203_harden_radius_session_lifecycle.sql',
            '20261204_identity_and_radius_event_order.sql'
        ]) applyFile(dbName, filename);

        await admin.query(`
            CREATE TABLE \`${legacyDbName}\`.mikrotiks (
              id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
              router_id VARCHAR(50) NOT NULL UNIQUE,
              router_name VARCHAR(255) NOT NULL,
              host VARCHAR(255) NOT NULL,
              user VARCHAR(100) NOT NULL,
              password VARCHAR(255) NOT NULL,
              serial_number VARCHAR(100) NULL
            ) ENGINE=InnoDB;
            CREATE TABLE \`${legacyDbName}\`.user_connection_logs (
              id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
              ip_address VARCHAR(50) NULL,
              nas_identity VARCHAR(128) NULL,
              acct_session_id VARCHAR(128) NULL,
              action ENUM('connect','disconnect','timeout','kicked','error','connect_failed') NOT NULL,
              UNIQUE KEY uniq_radius_log_session_action (nas_identity, acct_session_id, action)
            ) ENGINE=InnoDB;
            CREATE TABLE \`${legacyDbName}\`.radius_usage_sessions (
              id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
              nas_identity VARCHAR(64) NOT NULL,
              acct_session_id VARCHAR(128) NOT NULL,
              username VARCHAR(128) NULL,
              mac_address VARCHAR(50) NULL,
              input_octets BIGINT UNSIGNED NOT NULL DEFAULT 0,
              output_octets BIGINT UNSIGNED NOT NULL DEFAULT 0,
              last_accounting_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
              UNIQUE KEY uniq_radius_session (nas_identity, acct_session_id)
            ) ENGINE=InnoDB;
        `);
        applyFile(legacyDbName, '20261203_add_radius_usage_sessions.sql');
        applyFile(legacyDbName, '20261203_harden_radius_session_lifecycle.sql');
        applyFile(legacyDbName, '20261204_identity_and_radius_event_order.sql');
        applyFile(legacyDbName, '20261203_add_radius_usage_sessions.sql');
        applyFile(legacyDbName, '20261203_harden_radius_session_lifecycle.sql');
        applyFile(legacyDbName, '20261204_identity_and_radius_event_order.sql');
    }, 300000);

    afterAll(async () => {
        if (admin) {
            if (dbName && !existingSchema) await admin.query(`DROP DATABASE IF EXISTS \`${dbName}\``);
            if (legacyDbName) await admin.query(`DROP DATABASE IF EXISTS \`${legacyDbName}\``);
            await admin.end();
        }
    }, 120000);

    const migrationIntegrationTest = existingSchema ? test.skip : test;
    migrationIntegrationTest('all migrations execute on MySQL 8.0; guarded migrations repeat and lifecycle columns upgrade a legacy schema', async () => {
        const [[version]] = await admin.query('SELECT VERSION() AS version');
        expect(version.version).toMatch(/^8\.0\./);
        const [freshColumns] = await admin.query(`SHOW COLUMNS FROM \`${dbName}\`.radius_usage_sessions`);
        const freshNames = freshColumns.map(column => column.Field);
        for (const field of ['session_generation', 'user_id', 'started_event_timestamp', 'last_event_timestamp', 'last_event_status']) {
            expect(freshNames).toContain(field);
        }
        const [legacyColumns] = await admin.query(`SHOW COLUMNS FROM \`${legacyDbName}\`.radius_usage_sessions`);
        for (const field of ['session_generation', 'ended_at', 'user_id', 'started_event_timestamp', 'last_event_timestamp']) {
            expect(legacyColumns.map(column => column.Field)).toContain(field);
        }
        const [legacyLogIndex] = await admin.query(`SHOW INDEX FROM \`${legacyDbName}\`.user_connection_logs WHERE Key_name = 'uniq_radius_log_session_action'`);
        expect(legacyLogIndex.map(row => row.Column_name)).toEqual(['nas_identity', 'acct_session_id', 'session_generation', 'action']);
    });

    test('real Perl accounting persists usage and rejects missing or ambiguous identity without a false success', async () => {
        const [userInsert] = await admin.execute(
            `INSERT INTO \`${dbName}\`.users (name, phone_number, password, role, free_bytes, usage_until)
             VALUES (?, ?, ?, 'customer', 1000, DATE_SUB(NOW(), INTERVAL 1 DAY))`,
            ['MySQL integration customer', '255700000101', 'integration-hash']
        );
        await admin.execute(
            `INSERT INTO \`${dbName}\`.mikrotiks (router_id, router_name, host, user, password, serial_number)
             VALUES ('HB-INTEGRATION', 'Integration Router', '192.0.2.10', 'radius', 'secret', 'MYSQL8-INTEGRATION-001')`
        );
        const start = Math.floor(Date.now() / 1000) - 100;
        const base = {
            'Acct-Status-Type': 'Start',
            'User-Name': '255700000101',
            'NAS-IP-Address': '192.0.2.10',
            'NAS-Identifier': 'HB-INTEGRATION',
            'Acct-Session-Id': 'session-generation-test',
            'Event-Timestamp': start,
            'Calling-Station-Id': 'AA:BB:CC:DD:EE:01',
            'Acct-Input-Octets': 0,
            'Acct-Output-Octets': 0
        };

        expect(runAccounting({ ...base, 'NAS-IP-Address': undefined, 'NAS-Identifier': undefined })).toBe(1);
        expect(runAccounting({ ...base, 'Acct-Session-Id': undefined })).toBe(1);
        expect(runAccounting({ ...base, 'User-Name': undefined })).toBe(1);
        expect(runAccounting({ ...base, 'Event-Timestamp': undefined })).toBe(1);
        expect(runAccounting({ ...base, 'NAS-IP-Address': '192.0.2.99', 'NAS-Identifier': 'HB-UNKNOWN' })).toBe(1);
        expect(runAccounting(base)).toBe(2);
        expect(runAccounting(base)).toBe(2); // exact repeated Start is idempotent
        expect(runAccounting({ ...base, 'Event-Timestamp': start + 1 })).toBe(1); // newer Start cannot reset an active generation

        const interim = { ...base, 'Acct-Status-Type': 'Interim-Update', 'Event-Timestamp': start + 30, 'Acct-Input-Octets': 100, 'Acct-Output-Octets': 50 };
        expect(runAccounting(interim)).toBe(2);
        expect(runAccounting(interim)).toBe(2); // exact duplicate is idempotent
        expect(runAccounting({ ...interim, 'Event-Timestamp': start + 20, 'Acct-Input-Octets': 800 })).toBe(2); // older event is a no-op
        expect(runAccounting({ ...interim, 'Acct-Input-Octets': 900 })).toBe(1); // conflicting payload at same timestamp

        const stop = { ...interim, 'Acct-Status-Type': 'Stop', 'Event-Timestamp': start + 40, 'Acct-Input-Octets': 200, 'Acct-Output-Octets': 100 };
        expect(runAccounting(stop)).toBe(2);
        expect(runAccounting(stop)).toBe(2);

        await admin.execute(
            `INSERT INTO \`${dbName}\`.users (name, phone_number, password, role, free_bytes, usage_until)
             VALUES (?, ?, ?, 'customer', 1000, DATE_SUB(NOW(), INTERVAL 1 DAY))`,
            ['Second integration customer', '255700000102', 'integration-hash']
        );
        expect(runAccounting({ ...base, 'User-Name': '255700000102', 'Event-Timestamp': start + 100 })).toBe(2);
        const beforeStale = await admin.query(`SELECT free_bytes FROM \`${dbName}\`.users WHERE id = ?`, [userInsert.insertId + 1]);
        expect(runAccounting({ ...stop, 'Event-Timestamp': start + 50 })).toBe(2); // old-generation Stop is not charged to customer 2
        expect(runAccounting({ ...base, 'Acct-Status-Type': 'Interim-Update', 'User-Name': '255700000102', 'Event-Timestamp': start + 110, 'Acct-Input-Octets': 50, 'Acct-Output-Octets': 20 })).toBe(2);
        const afterNewGeneration = await admin.query(`SELECT free_bytes FROM \`${dbName}\`.users WHERE id = ?`, [userInsert.insertId + 1]);
        expect(beforeStale[0][0].free_bytes - afterNewGeneration[0][0].free_bytes).toBe(70);

        const [sessions] = await admin.query(`SELECT session_generation, user_id, input_octets, output_octets FROM \`${dbName}\`.radius_usage_sessions WHERE acct_session_id = 'session-generation-test'`);
        expect(sessions).toHaveLength(1);
        expect(sessions[0]).toMatchObject({ session_generation: 2, user_id: userInsert.insertId + 1, input_octets: 50, output_octets: 20 });
        const [logs] = await admin.query(`SELECT session_generation, action FROM \`${dbName}\`.user_connection_logs WHERE acct_session_id = 'session-generation-test' ORDER BY id`);
        expect(logs.map(row => [row.session_generation, row.action])).toEqual([[1, 'connect'], [1, 'disconnect'], [2, 'connect']]);
    }, 120000);
});
