# Captive Portal Diagnostic Report

## Confirmed evidence

The operator-provided MikroTik checks returned zero for:

- Enabled `/ip hotspot` server named `hotbando-server`.
- `/ip address` entry with comment `HotBando hotspot gateway`.
- Enabled `/ip dhcp-server` named `hotbando-dhcp`.
- `/interface bridge port` attached to `bridge-hotbando`.
- File `hotspot/login.html`.

That captured state does not contain the HotBando interception chain. It is sufficient to explain why that router state would not force unauthenticated Wi-Fi clients through the HotBando HotSpot login. It does **not** identify the precise failed RouterOS command/import step; no current router logs or full config import transcript were supplied in this audit.

## Source flow

`utils/routerProvision.js:generateProvisionScript()` generates bridge/radio membership, HotSpot gateway address, pool, DHCP, DNS, DNS redirect, HotSpot profile/server, walled-garden entries, RADIUS configuration, and the `hotspot/login.html` redirect to the configured `PUBLIC_BASE_URL` (`https://pure-hotbando.onrender.com`). The prep script verifies time synchronization before certificate-verified HTTPS. Provisioning requires RouterOS 7 and an active default route before configuration changes.

The customer web endpoint is served by the `/hotspot` frontend and `/api/hotspot/login` (`routes/hotspotApi.js` → `controllers/hotspotController.loginUser`). Account/voucher/ad entitlement is checked in the application, then the router HotSpot/RADIUS path grants access. Generated source and backend tests cannot prove the live router has the HotSpot server or that firewall/NAT and actual WAN forwarding work.

## Exact remaining live checks

On an isolated, authorized client/router test, inspect (read-only first):

1. RouterOS `/ip hotspot print detail`, `/ip hotspot profile print detail`, and `/file print detail` for login path and all referenced files.
2. DHCP server, pool, network, lease address/gateway/DNS on a test client.
3. Bridge port membership and enabled wireless interface SSID/security.
4. Complete relevant firewall filter/NAT rules in order, including dynamic HotSpot chains and FastTrack behavior.
5. DNS resolution and unauthenticated HTTP redirect from the isolated client.
6. Actual `/hotspot` metadata/query values and asset requests.
7. Invalid login denial, valid voucher/ad entitlement grant, expiry, logout, accounting, and actual internet reachability.
8. Router scheduler last-run status and the actual script source/import log; compare the downloaded full config with generated source/version.

Do not delete unfamiliar router files/rules or rerun provisioning until the exact failed import stage and WAN/bridge ownership are understood. No changes to the physical router were performed by this audit.
