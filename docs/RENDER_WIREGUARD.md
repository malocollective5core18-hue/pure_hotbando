# WireGuard when the web app runs on Render

## Current deployment boundary

The application code does not run WireGuard inside the Node container. The
supported Docker deployment places the application beside a persistent
WireGuard interface on a Linux host. The app writes peer descriptors to a host
bind mount; `scripts/hotbando-wg-apply` validates and applies them, while
systemd publishes aggregate runtime status in
`/etc/wireguard/.wg-status-result`.

Render Web Services route public inbound traffic to one HTTP port; they do not
provide the public UDP listener required for a WireGuard server. A Render
persistent disk belongs to that Render service and does not mount VPS host
paths. See [Render Web Services](https://render.com/docs/web-services) and
[Render persistent disks](https://render.com/docs/disks). This repository does not currently
implement a remote WireGuard agent or an authenticated API for sending peer
changes/status between Render and a separate WireGuard host. Setting
`WG_SERVER_PUBLIC_KEY` in Render alone is therefore insufficient. Approval and
configuration delivery must remain blocked until a real host integration is
available. Do not mark the router connected based on a configured key or a
peer descriptor written to Render's local filesystem.

## Existing host key and variables

Use the already-running WireGuard host identity; do not generate a replacement
key to clear an application error. On the Linux WireGuard host, inspect its
public key with:

```sh
sudo wg show wg0 public-key
```

This prints only the public key. Keep the private key in the host's persistent
`/etc/wireguard/wg0.conf`, protected by root-only permissions. Do not copy the
private key to Render, Git, application logs, or a support message. If the
interface is not running, stop and restore the host WireGuard service rather
than generating a new identity.

The app's current configuration names are:

| Variable | Purpose |
| --- | --- |
| `WG_SERVER_PUBLIC_KEY` | Existing host interface public key. It must match fresh host status. |
| `SERVER_PUBLIC_HOST` or `SERVER_PUBLIC_IP` | Public UDP-reachable WireGuard host address. This cannot be the Render HTTPS-only web URL. |
| `WG_PORT` | UDP listen port used by the host and generated router scripts. |
| `WG_SERVER_IP` | Server tunnel address, normally `10.7.0.1`. |
| `WG_NETWORK` | Tunnel CIDR, normally `10.7.0.0/16`. |
| `WG_PEERS_DIR` | Peer descriptor path. `/host-wireguard-peers` works only with the existing same-host Docker bind mount. |
| `WG_STATUS_FILE` | Aggregate host status path. The Compose deployment mounts it read-only into the app. |

Values must come from the existing host configuration. Do not use example,
placeholder, or newly generated public keys in production.

## Required deployment choice

Until a remote host agent is implemented and deployed, use the existing
same-host Docker architecture for both the application and WireGuard host, or
keep router approval disabled on Render. The current code fails closed when
Render cannot read fresh host status. A Render environment variable cannot
create the required public UDP listener, the remote host interface, or a
cross-host bind mount.

Any future Render-to-host integration must authenticate both directions,
limit peer writes to validated router descriptors, return the live interface
public key and current status, preserve existing peers, and confirm a requested
peer is present before the app returns approval success or serves full router
configuration.

## Safe recovery and rollback

1. Do not click **Approve and provision** while the app reports missing or
   stale WireGuard host status.
2. Confirm the existing host has `wg0` up, its expected UDP port open, the
   existing persistent `wg0.conf`, and the installed watcher enabled.
3. Restore the previous application version if approval checks cause an
   unrelated application regression. Do not replace `wg0.conf` or its key to
   roll back the app.
4. After a supported same-host or authenticated remote integration is live,
   verify the host status reports the matching public key and running
   interface. Then approve the pending router and confirm its peer appears in
   fresh host status before relying on the router's handshake.

An authenticated router heartbeat only confirms app-level contact. Operational
WireGuard connectivity still requires a fresh host-observed handshake.
