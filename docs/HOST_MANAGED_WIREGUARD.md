# Host-managed WireGuard for Render

## Architecture

Render hosts the PostgreSQL-backed HotBando web application. A separate Linux
host owns the WireGuard interface, private server key, UDP endpoint, peer
configuration, and handshake data. Render communicates with a small HTTPS
agent on that host using HMAC-signed, time-limited, replay-protected requests.
The agent accepts fixed operations only and invokes the existing peer-preserving
`hotbando-wg-apply` watcher; it does not accept shell commands or RouterOS text.

```text
Admin browser --HTTPS--> Render app --PostgreSQL--> Supabase
                             |
                             | Check Router Status: HTTPS + HMAC
                             v
                        Linux host agent --TCP 8728 over wg0--> MikroTik
                             | wg0 + private server key
                             + UDP WG endpoint <--> managed router peers
```

Render does not run a WireGuard interface and must not receive the server
private key. The PostgreSQL schema and application DB adapter are unchanged.

## Render environment

Set these secrets/settings on the Render web service after installing the host
agent:

| Variable | Value |
| --- | --- |
| `WG_HOST_AGENT_URL` | `https://<public-hostname>:9443` (HTTPS origin only) |
| `WG_HOST_AGENT_HMAC_SECRET` | The same 64-character hex secret stored on the host |
| `WG_SERVER_PUBLIC_KEY` | The actual public key read from `wg show wg0 public-key` on the host |
| `SERVER_PUBLIC_HOST` | Public DNS name of the WireGuard host (not the Render URL) |
| `SERVER_PUBLIC_IP` | Optional numeric host IP, used by services such as RADIUS |
| `WG_PORT` | Host's actual WireGuard UDP listen port; default `51820` |
| `WG_INTERFACE` | Host interface name; default `wg0` |
| `WG_NETWORK` | Router tunnel address range; default `10.77.0.0/24` |
| `WG_RESERVED_IPS` | Addresses unavailable for router peers; production reserves `10.77.0.1,10.77.0.2` |
| `ENCRYPTION_KEY` | Stable 64-character hex secret for encrypted router credentials and WireGuard key material |

`WG_HOST_AGENT_TIMEOUT_MS` is optional (1–30 seconds, default 10 seconds).
Generate `ENCRYPTION_KEY` once with `openssl rand -hex 32`, store it only in
Render's secret environment, and retain the same value across deployments. Do
not rotate it while encrypted records still need to be read.
Never add `WG_SERVER_PRIVATE_KEY` to Render. Do not copy the host's private key
into the app, build image, logs, or this repository.

## Linux host installation

Requirements: Ubuntu/Debian Linux, a working `wg0` (the installed watcher is
fixed to `/etc/wireguard/wg0.conf`) configured with a persistent
server key and address `10.77.0.1/24`, `wireguard-tools`, `iproute2`, `python3`,
`flock`, Node.js, OpenSSL, an HTTPS certificate and key for the host-agent
hostname, and the repository source on the host. The host must permit UDP
`WG_PORT` from routers. Keep the agent on `127.0.0.1:9443`; connect Render to it
through the configured Cloudflare Tunnel hostname. Do not open TCP 9443 to the
LAN as part of the default setup. `WG_AGENT_BIND` can be explicitly set to a
different literal IP when the host firewall and access path are configured for
it; localhost remains the installer default.

Install the watcher first, then the agent. This preserves the installer's
read-only check for existing live peers:

```bash
sudo bash scripts/install-wg-watcher.sh
sudo env WG_AGENT_TLS_CERT=/etc/letsencrypt/live/agent.example.com/fullchain.pem \
  WG_AGENT_TLS_KEY=/etc/letsencrypt/live/agent.example.com/privkey.pem \
  WG_AGENT_TLS_HOSTNAME=agent.example.com \
  bash scripts/install-wg-host-agent.sh
```

Run `bash scripts/install-wg-host-agent.sh --check-only` with the same
certificate settings before installing. The check validates the running
interface, configured network, readable certificate and key, key match, TLS
hostname, and existing env-file permissions without writing or starting a
service.

The installer creates a random 256-bit HMAC secret once in
`/etc/hotbando/wg-agent.env` (mode 0600); it does not create or rotate WireGuard
keys. A new agent binds to `127.0.0.1` and sets the network to
`10.77.0.0/24`. If the env file already exists, it is kept unchanged and must
already have mode 0600, a valid HMAC secret, localhost bind, and usable TLS
settings. Set the matching HMAC value in Render through its secret settings;
never place it in logs, API responses, chat, or source control.
To retrieve the host-side value during a secure host session, run
`sudo sed -n 's/^WG_HOST_AGENT_HMAC_SECRET=//p' /etc/hotbando/wg-agent.env`
and enter it directly into Render's secret setting. The installer does not
print the secret.

Check the service and live public key on the host:

```bash
sudo systemctl status hotbando-wg-agent
sudo wg show wg0 public-key
sudo wg show wg0 listen-port
sudo cat /etc/wireguard/.wg-status-result
```

Then set Render's `WG_SERVER_PUBLIC_KEY` to the exact first command output. The
app compares that value with the host's live interface before applying a router
peer. A missing agent, mismatched key, failed watcher, absent live interface,
or unconfirmed peer fails closed and does not release the RouterOS config.

## Provisioning and status guarantees

- The owner-issued, serial-bound enrollment credential authorizes registration.
  After its transaction commits, the app automatically asks the host to apply
  the peer. If the agent is temporarily unavailable, the router stays pending
  and its authenticated status poll retries the idempotent operation.
- Quick setup applies and verifies the server peer before modifying the router.
- Provisioning will not return the full configuration when peer application is
  not confirmed.
- The dashboard marks a router operational only after authenticated setup
  completion and a fresh server-observed WireGuard handshake, not merely an
  HTTP heartbeat or a config file.
- Peer sync and mutations are serialized by the host agent. Public keys and
  router tunnel IPs are validated against the configured network. Reconciliation
  preserves existing descriptors not in a particular database sync; removal
  requires an explicit owned-peer request.
- Removal is limited to peers with a HotBando-owned descriptor. The existing
  watcher preflight continues to block changes that would lose unrelated live
  peers.

The admin **Check Router Status** endpoint uses the same authenticated,
replay-protected HTTPS host-agent RPC. Render loads the registered router's
encrypted API credential from PostgreSQL, decrypts it for this one request,
and sends it only in the TLS-protected request body. The body is not persisted
as a job and is never logged or returned. The agent ignores any caller-supplied
target host: it resolves the router ID, tunnel address, and public key from its
owned peer descriptor, then verifies the exact `/32` is present on live `wg0`
before opening a bounded, read-only RouterOS API connection. It closes the
connection after collecting telemetry. No new database table, polling daemon,
public RouterOS port, or router-side configuration is introduced.

The response distinguishes host-agent unavailable/authentication/execution
failures, missing or inactive WireGuard peer identity, RouterOS timeout,
network failure, refused connection, rejected credentials, and malformed
telemetry. Only actual RouterOS identity/resource/session/interface responses
are reported as a successful live check. Duplicate simultaneous checks for a
router share one in-flight operation; later checks perform a fresh read.
Request IDs and host error IDs correlate safe logs without recording API
credentials or peer keys. The service never reports a config file alone as
proof of a live interface.

The host agent now requires the `node-routeros` package already declared by
the application to be resolvable from its installed repository directory for
this operation. Install/update the host-agent source and its production
dependencies before enabling the dashboard check; this source change does not
automatically update or restart the Ubuntu service.

## Recovery and rollback

1. If provisioning is blocked, check `systemctl status` and the agent journal on
   the Linux host, then inspect Render logs using the returned diagnostic.
2. Confirm TLS reachability, the shared HMAC secret, `WG_SERVER_PUBLIC_KEY`, the
   host's live public key, peer-preservation status, and the UDP endpoint.
3. Restore the previous Render environment values or unset both agent variables
   to return to the legacy co-located watcher mode. This only works when the app
   and WireGuard host actually share the mounted descriptor/status paths. It is
   not a viable Render-to-separate-host fallback.
4. Do not rotate the server key as a troubleshooting step. Key rotation is a
   planned maintenance operation requiring all router peers to be updated.

## Verification limits

Automated tests can verify signatures, replay rejection, input validation,
timeouts, caller gating, and mocked host command failures. They cannot prove
that the production host is reachable, that its firewall passes UDP, or that a
physical MikroTik completes a handshake. Those require checking the actual host
and router after the service and Render settings are installed.
