# MikroTik Installed File and Object Manifest

This manifest distinguishes repository/generated expectations from physical evidence. It is not a declaration that the production router is fully installed.

| Required item | Expected RouterOS path/object | Source | Current evidence | Status |
|---|---|---|---|---|
| Preparation response | Temporary unique file, removed after verification | `generatePreparationScript()` | Earlier user output showed successful preparation; current filesystem not inspected | NOT VERIFIED now |
| Registration response | Temporary unique file, removed after import | `generateRegistrationScript()` | Earlier user output showed server-verified registration | NOT VERIFIED now |
| Poll scheduler | `/system scheduler` name `hotbando-poll`, comment `HotBando poll v3` | `generateWaitScript()` | User reported count 1; comment/source/enabled/last-run not inspected | PARTIAL: name count only |
| Heartbeat scheduler | `/system scheduler` name `hotbando-heartbeat`, comment `HotBando heartbeat v3` | wait/full config generator | User reported count 1; source and successful authenticated call not inspected | PARTIAL: name count only |
| Watchdog scheduler | `/system scheduler` name `hotbando-watchdog`, comment `HotBando watchdog` | full config generator | No terminal evidence | NOT VERIFIED |
| Portal login | `hotspot/login.html` | full config generator | User's check returned count 0 | MISSING in that captured router state |
| HotSpot server | `/ip hotspot`, name `hotbando-server`, enabled | full config generator | User's check returned count 0 | MISSING in that captured router state |
| HotSpot gateway | `/ip address`, comment `HotBando hotspot gateway` | full config generator | User's check returned count 0 | MISSING in that captured router state |
| DHCP service | `/ip dhcp-server`, name `hotbando-dhcp`, enabled | full config generator | User's check returned count 0 | MISSING in that captured router state |
| HotSpot bridge | bridge `bridge-hotbando` plus owned wireless ports | full config generator | User's bridge-port check returned count 0 | MISSING in that captured router state |
| WireGuard client and peer | `wg-hotbando` interface + server peer | full config generator | No contemporaneous RouterOS interface/peer output supplied | NOT VERIFIED |
| Remote repair script file | `data/router-repairs/<safe-router-id>.rsc` on server; token is temporary | `routes/zeroTouch.js` | No current repair state output | NOT VERIFIED |

## Integrity limitations

The supplied terminal evidence did not include file contents or hashes. Source generates `login.html`, but no live content comparison is possible. Script download and HTTP success are not proof of import. Do not delete or replace unfamiliar files or schedulers. Preserve the existing timezone/NTP entries and existing peer configuration while collecting current read-only output.
