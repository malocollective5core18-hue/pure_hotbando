# Router Status Consistency Report

## Confirmed defects and repairs

| Evidence path | Previous defect | Repair |
|---|---|---|
| `controllers/adminController.js:getAllRoutersStatus` | `last_seen` was labeled heartbeat; provisioning writes it before a heartbeat. DB-only health marked `apiReachable` and returned synthetic zero metrics. | Select distinct heartbeat/poll/setup timestamps; derive state from heartbeat + host-observed handshake; metrics are null until direct API probe. |
| `utils/mikrotik.js:getRouterHealth` | DB status was represented as a live health check, with CPU/memory/users hard-coded to zero. | Uses live RouterOS telemetry; failure is `unknown` and values unavailable. |
| `utils/mikrotik.js:getRouterConnection` | Stored `offline` prevented API recovery; success wrote `status=online` and `last_seen`; password guesses tried defaults. | Offline is not a connection gate; direct API result does not overwrite heartbeat/status; only saved credential is attempted. |
| `utils/wireguard.js:getWireGuardPeers` | Callers could not reliably distinguish unavailable host runtime data from a peer with no handshake. | Returns `runtimeAvailable` and per-peer handshake observation metadata. |
| `routes/zeroTouch.js` poll handlers | No separate authenticated polling timestamp. | Records `last_poll_at`; distinct from heartbeat and config verification. |
| Admin Vue | `false` fleet `isOnline` was shown as OFFLINE, missing telemetry became zero-like values. | Shows ONLINE only from strict evidence; has DEGRADED/UNKNOWN filters and labels; detail click requests live API. |

## State definitions

- **ONLINE:** configured plus heartbeat age ≤ 5 minutes plus host handshake age ≤ 180 seconds.
- **DEGRADED:** one, but not both, of heartbeat and handshake is fresh.
- **OFFLINE:** liveness evidence exists but all available evidence is stale.
- **UNKNOWN:** insufficient runtime evidence, including unavailable WireGuard runtime with no heartbeat.
- **REGISTERED / AWAITING_CONNECTION / VERIFYING / FAILED:** use `setup_status` and heartbeat evidence as implemented in `utils/routerLifecycle.js`.

`last_seen` remains available as a historical activity timestamp but is not interpreted as a heartbeat. `last_poll_at` means an authenticated polling request was accepted and processed; it does not prove a downloaded script executed. `setup_completed_at` is only set by the existing completion flow after a fresh server-observed WireGuard handshake.

## Live management detail

The fleet request deliberately does not open a RouterOS connection per router. Clicking a router invokes its live status route. `getFullRouterStatus()` fails if required RouterOS reads fail or the system identity/resource payload is malformed. The response cannot silently replace missing telemetry with fabricated zeroes. On failure, the endpoint returns HTTP 503.

## Remaining consistency blockers

- The additive PostgreSQL migration must be applied before deploying the code because the dashboard query reads `mikrotiks.last_poll_at`.
- The production Render commit and current DB schema were not independently checked this turn.
- No authenticated API poll or RouterOS API probe was made against the production router.
- The backend database stores aggregate/router metadata, while full live interface/session data is collected only on a detail request; not every dashboard field is currently persisted.
- The current enrollment record's management credential/configuration was not inspected. An empty stored password now produces an actionable unavailable result instead of trying defaults.
