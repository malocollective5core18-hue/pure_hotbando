# RADIUS Configuration Ownership Report

## Findings

| Setting | Purpose / owner in current architecture | HotBando behavior |
| --- | --- | --- |
| Router `/radius` entry | Router acting as a RADIUS client (NAS) | Manages only entry with comment `HotBando FreeRADIUS`; targets the WireGuard server at UDP 1812/1813. Rejects duplicate HotBando entries. |
| Router `/radius incoming` | Router listening for unsolicited Disconnect/CoA requests | No current HotBando caller or configured FreeRADIUS listener requires it. Provisioning now leaves `accept` and `port` untouched. |
| FreeRADIUS listeners | Auth and accounting service | `freeradius/sites-available/hotbando` listens on 1812 auth and 1813 accounting. `clients.conf` allows the WireGuard router subnet. |
| Disconnect path | HotSpot session management | Uses RouterOS API methods, not RADIUS Disconnect-Request. |

## Router observation provided by operator

`/radius incoming`: `accept=no`, `port=3799`, `vrf=main`; `/radius print detail` showed no entries at the time of the supplied inspection. This was not re-read live during the repository change. The value 3799 is preserved; no RADIUS entry or secret was changed by this work.

## Ownership decision

The current source does not establish HotBando ownership of the router's incoming listener. Treat it as operator-managed. Required provisioning must not mutate it. Incoming CoA/Disconnect is optional and currently unsupported by the application integration; if added later, it needs an explicit server listener, authenticated sender, a documented single port, and dedicated end-to-end tests.

## Unknowns

- Whether another service on the user's network sends Disconnect/CoA to this router.
- Whether the router currently has any RADIUS server entries after the reported inspection.
- Whether the deployed Render commit has received the correction.
- Whether auth/accounting packets traverse the live WireGuard path successfully.
