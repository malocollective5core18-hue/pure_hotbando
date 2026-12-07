const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const root = path.join(__dirname, '..');
const installer = path.join(root, 'scripts/install-wg-host-agent.sh');

function setup() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hb-agent-installer-'));
    const bin = path.join(dir, 'bin');
    fs.mkdirSync(bin);
    const config = path.join(dir, 'wg0.conf');
    fs.writeFileSync(config, '[Interface]\nAddress = 10.77.0.1/24\n');
    const cert = path.join(dir, 'cert.pem');
    const key = path.join(dir, 'key.pem');
    const generated = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key,
        '-out', cert, '-days', '1', '-subj', '/CN=wg.example.test', '-addext', 'subjectAltName=DNS:wg.example.test'], { encoding: 'utf8' });
    if (generated.status !== 0) throw new Error(generated.stderr);
    fs.writeFileSync(path.join(bin, 'ip'), '#!/bin/sh\nif [ "$1" = "-o" ]; then echo "2: wg0 inet 10.77.0.1/24 scope global wg0"; exit 0; fi\nexit 0\n', { mode: 0o755 });
    fs.writeFileSync(path.join(bin, 'wg'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    const envFile = path.join(dir, 'agent.env');
    const env = {
        PATH: `${bin}:${process.env.PATH}`,
        WG_AGENT_ENV_FILE: envFile,
        WG_AGENT_TEST_CONFIG_FILE: config,
        WG_AGENT_TLS_CERT: cert,
        WG_AGENT_TLS_KEY: key,
        WG_AGENT_TLS_HOSTNAME: 'wg.example.test',
        WG_NETWORK: '10.77.0.0/24',
        WG_AGENT_BIND: '127.0.0.1',
        WG_CONFIG_FILE: config
    };
    return { dir, config, cert, key, envFile, env };
}

function existingEnv({ config, cert, key, network = '10.77.0.0/24', bind = '127.0.0.1' }) {
    return `WG_AGENT_PORT=9443\nWG_AGENT_BIND=${bind}\nWG_INTERFACE=wg0\nWG_NETWORK=${network}\nWG_RESERVED_IPS=10.77.0.1,10.77.0.2\nWG_HOST_AGENT_HMAC_SECRET=${'a'.repeat(64)}\nWG_AGENT_TLS_CERT=${cert}\nWG_AGENT_TLS_KEY=${key}\nWG_AGENT_TLS_HOSTNAME=wg.example.test\nWG_CONFIG_FILE=${config}\n`;
}

describe('host-agent installer validation mode', () => {
    test('systemd allows the Netlink family required by wg while retaining the other socket restrictions', () => {
        const unit = fs.readFileSync(path.join(root, 'scripts/systemd/hotbando-wg-agent.service'), 'utf8');
        expect(unit).toContain('RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6');
    });

    test('validates localhost bind, network, interface, certificate, and key without changing files', () => {
        const fixture = setup();
        const contents = existingEnv(fixture);
        fs.writeFileSync(fixture.envFile, contents, { mode: 0o600 });
        const result = spawnSync('bash', [installer, '--check-only'], { cwd: root, env: fixture.env, encoding: 'utf8' });
        expect(result.status).toBe(0);
        expect(result.stdout).toContain('network=10.77.0.0/24 bind=127.0.0.1');
        expect(fs.readFileSync(fixture.envFile, 'utf8')).toBe(contents);
        expect(fs.readdirSync(fixture.dir).sort()).toEqual(['agent.env', 'bin', 'cert.pem', 'key.pem', 'wg0.conf'].sort());
        fs.rmSync(fixture.dir, { recursive: true, force: true });
    });

    test('rejects invalid network and certificate/key mismatch without writing', () => {
        const fixture = setup();
        const otherKey = path.join(fixture.dir, 'other-key.pem');
        const generated = spawnSync('openssl', ['genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', otherKey], { encoding: 'utf8' });
        expect(generated.status).toBe(0);
        const original = existingEnv({ ...fixture, network: '10.77.1.1/24' });
        fs.writeFileSync(fixture.envFile, original, { mode: 0o600 });
        let result = spawnSync('bash', [installer, '--check-only'], { cwd: root, env: fixture.env, encoding: 'utf8' });
        expect(result.status).not.toBe(0);
        expect(fs.readFileSync(fixture.envFile, 'utf8')).toBe(original);

        const mismatch = existingEnv(fixture).replace(fixture.key, otherKey);
        fs.writeFileSync(fixture.envFile, mismatch, { mode: 0o600 });
        result = spawnSync('bash', [installer, '--check-only'], { cwd: root, env: fixture.env, encoding: 'utf8' });
        expect(result.status).not.toBe(0);
        expect(result.stderr).toMatch(/do not match/);
        expect(fs.readFileSync(fixture.envFile, 'utf8')).toBe(mismatch);
        fs.rmSync(fixture.dir, { recursive: true, force: true });
    });

    test('requires both the host and pre-existing router addresses to remain reserved', () => {
        const fixture = setup();
        const contents = existingEnv(fixture).replace('WG_RESERVED_IPS=10.77.0.1,10.77.0.2', 'WG_RESERVED_IPS=10.77.0.1');
        fs.writeFileSync(fixture.envFile, contents, { mode: 0o600 });
        const result = spawnSync('bash', [installer, '--check-only'], { cwd: root, env: fixture.env, encoding: 'utf8' });
        expect(result.status).not.toBe(0);
        expect(result.stderr).toMatch(/existing-router addresses must both be reserved/);
        expect(fs.readFileSync(fixture.envFile, 'utf8')).toBe(contents);
        fs.rmSync(fixture.dir, { recursive: true, force: true });
    });

    test('rejects a certificate whose SAN does not match the configured hostname', () => {
        const fixture = setup();
        const contents = existingEnv(fixture).replace('WG_AGENT_TLS_HOSTNAME=wg.example.test', 'WG_AGENT_TLS_HOSTNAME=wrong.example.test');
        fs.writeFileSync(fixture.envFile, contents, { mode: 0o600 });
        const result = spawnSync('bash', [installer, '--check-only'], { cwd: root, env: fixture.env, encoding: 'utf8' });
        expect(result.status).not.toBe(0);
        expect(result.stderr).toMatch(/not valid for WG_AGENT_TLS_HOSTNAME/);
        expect(fs.readFileSync(fixture.envFile, 'utf8')).toBe(contents);
        fs.rmSync(fixture.dir, { recursive: true, force: true });
    });

    test('fails when WireGuard host dependencies are missing', () => {
        const fixture = setup();
        const contents = existingEnv(fixture);
        fs.writeFileSync(fixture.envFile, contents, { mode: 0o600 });
        fs.unlinkSync(path.join(fixture.dir, 'bin', 'wg'));
        fs.symlinkSync('/usr/bin/dirname', path.join(fixture.dir, 'bin', 'dirname'));
        const result = spawnSync('/bin/bash', [installer, '--check-only'], {
            cwd: root, env: { ...fixture.env, PATH: path.join(fixture.dir, 'bin') }, encoding: 'utf8'
        });
        expect(result.status).not.toBe(0);
        expect(result.stderr).toMatch(/Required command is missing: wg/);
        expect(fs.readFileSync(fixture.envFile, 'utf8')).toBe(contents);
        fs.rmSync(fixture.dir, { recursive: true, force: true });
    });

    test('defaults to localhost and supports an explicit bind without rewriting env', () => {
        const source = fs.readFileSync(installer, 'utf8');
        expect(source).toContain('BIND="${WG_AGENT_BIND:-127.0.0.1}"');
        const fixture = setup();
        const contents = existingEnv({ ...fixture, bind: '0.0.0.0' });
        fs.writeFileSync(fixture.envFile, contents, { mode: 0o600 });
        const result = spawnSync('bash', [installer, '--check-only'], { cwd: root, env: fixture.env, encoding: 'utf8' });
        expect(result.status).toBe(0);
        expect(result.stdout).toContain('bind=0.0.0.0');
        expect(fs.readFileSync(fixture.envFile, 'utf8')).toBe(contents);
        fs.rmSync(fixture.dir, { recursive: true, force: true });
    });
});
