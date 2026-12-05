const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const perlDir = path.join(__dirname, '..', 'freeradius', 'perl');
const authSource = fs.readFileSync(path.join(perlDir, 'hotbando_auth.pl'), 'utf8');
const dockerfile = fs.readFileSync(path.join(__dirname, '..', 'freeradius', 'Dockerfile'), 'utf8');
const schema = fs.readFileSync(path.join(__dirname, '..', 'database', 'schema.sql'), 'utf8');
const migration = fs.readFileSync(path.join(__dirname, '..', 'database', 'migrations', '20261203_add_radius_usage_sessions.sql'), 'utf8');
const lifecycleMigration = fs.readFileSync(path.join(__dirname, '..', 'database', 'migrations', '20261203_harden_radius_session_lifecycle.sql'), 'utf8');
const sqlQueries = fs.readFileSync(path.join(__dirname, '..', 'freeradius', 'sql', 'postgresql', 'queries.conf'), 'utf8');
const postgresSchema = fs.readFileSync(path.join(__dirname, '..', 'database', 'schema.postgres.sql'), 'utf8');

function perlJson(expression) {
  const output = execFileSync('perl', [
    '-I' + perlDir,
    '-MJSON::PP',
    '-MHotBandoAccounting=calculate_usage_delta,split_allowance_delta',
    '-e',
    'print encode_json(' + expression + ');',
  ], { encoding: 'utf8' });
  return JSON.parse(output);
}

describe('FreeRADIUS accounting invariants', () => {
  test('repeated and out-of-order cumulative counters do not charge twice', () => {
    expect(perlJson('calculate_usage_delta(100, 200, 100, 200)')).toBe(0);
    expect(perlJson('calculate_usage_delta(100, 200, 150, 250)')).toBe(100);
    expect(perlJson('calculate_usage_delta(100, 200, 50, 250)')).toBe(50);
  });

  test('active capped package consumes paid bytes before free bytes', () => {
    expect(perlJson('do { my ($p, $f) = split_allowance_delta({ paid_active => 1, paid_data_limit_bytes => 1000, paid_bytes_remaining => 80, free_bytes => 100 }, 100); [$p, $f] }'))
      .toEqual([80, 20]);
  });

  test('expired paid bytes are retained; only the authorized free allowance is consumed', () => {
    expect(perlJson('do { my ($p, $f) = split_allowance_delta({ paid_active => 0, paid_data_limit_bytes => 1000, paid_bytes_remaining => 800, free_bytes => 100 }, 60); [$p, $f] }'))
      .toEqual([0, 60]);
  });

  test('active uncapped paid entitlement does not debit byte buckets', () => {
    expect(perlJson('do { my ($p, $f) = split_allowance_delta({ paid_active => 1, paid_data_limit_bytes => 0, paid_bytes_remaining => 0, free_bytes => 100 }, 60); [$p, $f] }'))
      .toEqual([0, 0]);
  });

  test('accounting serializes session and customer rows and reports persistence failures', () => {
    expect(authSource).toMatch(/SELECT input_octets, output_octets, username, user_id, session_generation[\s\S]*?FROM radius_usage_sessions WHERE nas_identity = \? AND acct_session_id = \? FOR UPDATE/);
    expect(authSource).toMatch(/SELECT id, mac_address FROM users[\s\S]*?phone_number = \? OR REPLACE\(REPLACE\(REPLACE\(LOWER\(mac_address\)/);
    expect(authSource).toMatch(/die 'accounting username does not identify exactly one active customer' unless \@\$users == 1/);
    expect(authSource).toMatch(/RLM_MODULE_FAIL\s*=>\s*1/);
    expect(authSource).toMatch(/return RLM_MODULE_FAIL;/);
    expect(authSource).toMatch(/HB-RADIUS-ACCOUNTING-001/);
    expect(dockerfile).toMatch(/COPY perl\/HotBandoAccounting\.pm \/etc\/raddb\/mods-config\/perl\/HotBandoAccounting\.pm/);
    expect(authSource).toContain('DBI:Pg:dbname=');
    expect(dockerfile).toContain('sql/postgresql/queries.conf');
    expect(postgresSchema).toContain('CREATE OR REPLACE VIEW radius_radcheck');
    expect(postgresSchema).toContain('CREATE OR REPLACE VIEW radius_active_sessions');
  });

  test('upgrade migration defines the same idempotent per-session table as fresh schema', () => {
    for (const column of [
      '`nas_identity` VARCHAR(256) NOT NULL',
      '`acct_session_id` VARCHAR(128) NOT NULL',
      '`session_generation` BIGINT UNSIGNED NOT NULL DEFAULT 1',
      '`input_octets` BIGINT UNSIGNED NOT NULL DEFAULT 0',
      '`output_octets` BIGINT UNSIGNED NOT NULL DEFAULT 0',
      '`ended_at` DATETIME NULL',
      'UNIQUE KEY `uniq_radius_session` (`nas_identity`, `acct_session_id`)'
    ]) {
      expect(schema).toContain(column);
      expect(migration).toContain(column);
    }
    expect(migration).toMatch(/CREATE TABLE IF NOT EXISTS `radius_usage_sessions`/);
  });

  test('NAS session key prefers NAS-IP and accounting records session starts/stops', () => {
    expect(authSource).toMatch(/my \$nas_ip = \$RAD_REQUEST\{'NAS-IP-Address'\}/);
    expect(authSource).toMatch(/ip:\$nas_ip/);
    expect(authSource).not.toContain("'unknown-nas'");
    expect(authSource).toMatch(/HB-RADIUS-ACCOUNTING-002:[\s\S]*?return RLM_MODULE_FAIL;/);
    expect(authSource).toMatch(/HB-RADIUS-ACCOUNTING-003:[\s\S]*?return RLM_MODULE_FAIL;/);
    expect(authSource).toMatch(/started_event_timestamp/);
    expect(authSource).toMatch(/last_event_timestamp/);
    expect(authSource).toMatch(/event_timestamp < \$session->\{started_event_timestamp\}/);
    expect(authSource).toMatch(/\$session->\{session_generation\}\+\+/);
    expect(authSource).toMatch(/UPDATE user_connection_logs[\s\S]*?session_generation = \? AND action = 'connect'/);
    expect(authSource).toMatch(/status eq 'start' \|\| \$status eq 'interim-update' \|\| \$status eq 'stop'/);
    expect(authSource).toMatch(/INSERT INTO user_connection_logs[\s\S]*?VALUES \(\?, \?, \?, \?, \?, \?, \?, 'connect'[^;]*ON CONFLICT DO NOTHING/);
    expect(sqlQueries).not.toMatch(/%\{(?:NAS-IP-Address|NAS-Identifier|Acct-Session-Id|Calling-Station-Id)/);
    expect(sqlQueries).toMatch(/start\s*\{\s*-query = "SELECT 1"/);
    expect(lifecycleMigration).toContain('uniq_radius_log_session_action');
    expect(schema).toContain('`nas_identity` VARCHAR(256) NULL');
    expect(schema).toContain('`acct_session_id` VARCHAR(128) NULL');
    expect(schema).toContain('UNIQUE KEY `uniq_radius_log_session_action` (`nas_identity`, `acct_session_id`, `session_generation`, `action`)');
    expect(lifecycleMigration).toContain('session_generation` BIGINT UNSIGNED NOT NULL DEFAULT 1');
    expect(lifecycleMigration).toContain("hb_radius_add_column('radius_usage_sessions', 'ended_at'");
    expect(lifecycleMigration).not.toMatch(/\bADD COLUMN IF NOT EXISTS\b/);
    expect(fs.readFileSync(path.join(__dirname, '..', 'database', 'migrations', '20261204_identity_and_radius_event_order.sql'), 'utf8'))
      .toContain("'started_event_timestamp'");
  });

  test('connection log values use DBI bind parameters and include session generation', () => {
    const result = JSON.parse(execFileSync('perl', [
      '-I' + perlDir, '-MJSON::PP', '-e', `
        use strict;
        package MockDB;
        sub new { bless { calls => [] }, shift }
        sub selectall_arrayref { return [{ id => 23, router_id => 'router-a' }]; }
        sub selectrow_array { return 23; }
        sub do { my ($self, $sql, $attr, @bind) = @_; push @{$self->{calls}}, [$sql, @bind]; return 1; }
        package main;
        do './freeradius/perl/hotbando_auth.pl' or die $@ || $!;
        my $db = MockDB->new();
        main::_write_connection_log($db, 'start', '10.0.0.1', 'router-a', 'ip:10.0.0.1', q{session' OR 1=1}, 4, 17, 'AA:BB:CC:DD:EE:FF', 0, 0, 0);
        print encode_json($db->{calls});
      `
    ], { encoding: 'utf8' }));

    const [sql, ...bind] = result[0];
    expect(sql).toContain('VALUES (?, ?, ?, ?, ?, ?, ?, \'connect\'');
    expect(sql).not.toContain("session' OR 1=1");
    expect(bind).toContain("session' OR 1=1");
    expect(bind).toContain(4);
    expect(sql).toContain('session_generation');
  });
});
