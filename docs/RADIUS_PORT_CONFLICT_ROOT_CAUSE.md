# RADIUS Port Conflict — Root Cause

## Verified source findings

- `utils/routerProvision.js` previously stopped provisioning unless `/radius incoming get port` was `1700`, then later enabled incoming RADIUS with `/radius incoming set accept=yes`. The guard never configured that port.
- RouterOS incoming RADIUS is its listener for unsolicited Disconnect/CoA messages. MikroTik documents the default listener port as 1700; the supplied router output reports `accept=no`, `port=3799`.
- HotBando's generated router RADIUS client entry targets FreeRADIUS over WireGuard at UDP 1812 (authentication) and 1813 (accounting). `freeradius/sites-available/hotbando` listens on those ports.
- The configured FreeRADIUS virtual server has auth/accounting listeners, but no CoA/Disconnect listener. Repository search found no backend CoA/Disconnect sender. User disconnect is performed through the RouterOS API (`hotspotController` → `mikrotikService.removeUserFromRouter`).
- MikroTik documents `/radius incoming` as a listener for unsolicited Disconnect messages, with default port 1700. FreeRADIUS documents Disconnect/CoA as a separate dynamic-authorization protocol (commonly UDP 3799, though MikroTik commonly uses 1700). [MikroTik RADIUS documentation](https://help.mikrotik.com/docs/spaces/ROS/pages/328097/RADIUS), [FreeRADIUS Disconnect Messages](https://wiki.freeradius.org/protocol/Disconnect-Messages).

## Root cause

The provisioning script incorrectly treated the RouterOS incoming-listener port as a required HotBando authentication/accounting setting. The existing 3799 value is not the cause of a missing auth/accounting path. Enabling incoming requests was also unnecessary for the implemented workflow and could alter an operator setting without a feature using it.

Git history shows this check was present in the original generated provisioning script; it does not record a design rationale for requiring 1700. RouterOS's 1700 default explains the likely source of confusion, but the exact intent cannot be proven from repository history.

## Correction

The generated script no longer checks or changes `/radius incoming`. It continues to create/update only the HotBando-owned `/radius` client entry for ports 1812/1813. Thus `accept=no, port=3799` remains unchanged and does not block normal HotBando RADIUS provisioning.

## Evidence limits

The router values above were supplied by the operator, not read directly by this code review. Local tests can verify generated text and ownership boundaries; they cannot prove successful import, live RADIUS packet exchange, or captive-portal operation on the RB2011. Render deployment and live router validation remain required.
