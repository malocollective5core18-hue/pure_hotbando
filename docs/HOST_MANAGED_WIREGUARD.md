# Host-managed WireGuard for Render

## Architecture

Render hosts the PostgreSQL-backed HotBando web application. A separate Linux
host owns the WireGuard interface, private server key, UDP endpoint, peer
configuration, and handshake data. Render communicates with a small HTTPS
agent on that host using HMAC-signed, time-limited, replay-protected requests.
The agent accepts fixed operations only and invokes the existing peer-preserving
`hotbando-wg-apply` watcher; it does not accept shell commands or RouterOS text.

```text
Browser / MikroTik --HTTPS--> Render app --HTTPS + HMAC--> Linux WG host
                                 |                          | wg0 + private key
                                 +-- PostgreSQL             + UDP 51820 <--> routers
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
| `WG_NETWORK` | Router tunnel address range; default `10.7.0.0/16` |

`WG_HOST_AGENT_TIMEOUT_MS` is optional (1–30 seconds, default 10 seconds).
Never add `WG_SERVER_PRIVATE_KEY` to Render. Do not copy the host's private key
into the app, build image, logs, or this repository.

## Linux host installation

Requirements: Ubuntu/Debian Linux, a working `wg0` configured with a persistent
server key, `wireguard-tools`, `iproute2`, `python3`, `flock`, Node.js, OpenSSL,
an HTTPS certificate for the host agent DNS name, and the repository source on
the host. The host must permit UDP `WG_PORT` from routers and TCP `9443` from
Render. Restrict TCP access by source IP where the deployment network provides
stable Render egress; HMAC authentication and HTTPS remain mandatory.

Install the watcher first, then the agent. This preserves the installer's
read-only check for existing live peers:

```bash
sudo bash scripts/install-wg-watcher.sh
sudo WG_AGENT_TLS_CERT=/etc/letsencrypt/live/wg-host.example.com/fullchain.pem \
  WG_AGENT_TLS_KEY=/etc/letsencrypt/live/wg-host.example.com/privkey.pem \
  bash scripts/install-wg-host-agent.sh
```

The installer creates a random 256-bit HMAC secret once in
`/etc/hotbando/wg-agent.env` (mode 0600); it does not create or rotate WireGuard
keys. If that file already exists, it is kept. Copy the secret securely into
Render's `WG_HOST_AGENT_HMAC_SECRET`; the helper command printed by the installer
reads it on the host. Do not paste the secret into chat or commit it.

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

- Owner approval changes the router to `configuring` only after the host confirms
  the peer is present on the live interface.
- Quick setup applies and verifies the server peer before modifying the router.
- Provisioning will not return the full configuration when peer application is
  not confirmed.
- `configured`/operational state still requires a fresh server-observed
  WireGuard handshake (not merely an HTTP heartbeat or a config file).
- Peer sync and mutations are serialized by the host agent. Public keys and
  router tunnel IPs are validated against the configured network. Reconciliation
  preserves existing descriptors not in a particular database sync; removal
  requires an explicit owned-peer request.
- Removal is limited to peers with a HotBando-owned descriptor. The existing
  watcher preflight continues to block changes that would lose unrelated live
  peers.

The Render admin server-status endpoint reads runtime state from the host agent.
If it cannot reach the agent, status is `running: false` and includes a safe
diagnostic. The service never reports a config file alone as proof of a live
interface.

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
