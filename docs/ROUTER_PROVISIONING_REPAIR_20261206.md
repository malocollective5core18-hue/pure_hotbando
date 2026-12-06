# Router provisioning repair evidence — 2026-12-06

## Scope and decision

This review covers the generated zero-touch RouterOS provisioning path and its completion state transition in the `pure_hotbando` PostgreSQL/Supabase branch. It does not claim to be an exhaustive audit of every application feature. Source-backed fixes are implemented; merge/deployment readiness remains **UNVERIFIED** until the generated script is imported on supported MikroTik hardware and the hosted environment is checked.

## Code map and request path

| Concern | Source of truth |
| --- | --- |
| Express startup, middleware, route mounting and PostgreSQL adapter | `index.js`, `config/database.js` |
| Zero-touch registration, polling and heartbeat endpoints | `routes/zeroTouch.js` |
| Stable router identity, registration and connect state | `utils/routerIdentity.js`, `utils/routerProvision.js` |
| Generated RouterOS bootstrap, wait and full provisioning scripts | `utils/routerProvision.js` |
| Server-side WireGuard peer/handshake status | `utils/wireguard.js` |
| Router records and setup state | `supabase/migrations/20261205000000_initial_schema.sql`, `supabase/migrations/20261205100000_runtime_scheduler_columns.sql` |
| Route/script regression evidence | `tests/provisioningFlow.test.js`, `tests/provisionPoll.test.js`, `tests/routerProvisionScripts.test.js` |

Lifecycle established from source:

1. `POST /api/zero-touch/register` validates the registration secret and physical identity, creates or resolves the router record, and returns a wait script while the router remains pending.
2. Owner approval/connect provisions the WireGuard peer and moves the record into `configuring`; poll requests obtain the generated full script. Script delivery alone does not mark the router configured or online.
3. The script runs preflight checks before configuration writes, reconciles tagged HotBando resources, then sends a completion heartbeat in the request body.
4. `POST /api/zero-touch/heartbeat` promotes a configuring router only when the server reports a running WireGuard interface and a recent handshake (0–180 seconds) for that router’s stored public key. A heartbeat still refreshes liveness without asserting setup completion.

The heartbeat is transport evidence for a current WireGuard peer. It does not prove a client can associate, receive DHCP, pass RADIUS, resolve DNS, or reach the internet.

## Findings and disposition

| Finding | Disposition | Evidence / remaining limit |
| --- | --- | --- |
| A generated script could proceed on RouterOS 6 although its WireGuard workflow requires RouterOS 7. | **FIXED in source** | Version guard is before configuration mutations; script contract test asserts ordering. No physical import test. |
| Retry cleanup/removal selectors could affect resources by interface or broad comment matching. | **FIXED in source** | Removed broad DHCP server removal and narrowed managed selectors; generator tests assert these selectors are absent. |
| Existing router services may share a HotBando-named DHCP pool or hotspot profile. | **PARTIALLY FIXED** | Preflight aborts when another DHCP server/hotspot server references those resources. This is string/ID behavior in generated source, not verified on RouterOS. |
| Full-script delivery could be treated as successful setup before the router completed configuration. | **FIXED in source** | Delivery stays `configuring`; promotion requires server-observed fresh handshake; focused route tests cover missing and fresh handshake. |
| Registration and poll scripts previously risked putting the shared secret in query strings. | **FIXED for newly generated scripts** | They now POST secret-bearing form bodies over HTTPS with certificate checking. Existing routers running old scripts may still issue legacy GET requests until updated. |
| Exact RouterOS parser behavior, resource ownership semantics, and recovery after a partial import. | **UNVERIFIED** | No real RouterOS device/emulator was available. Unit tests inspect generated text only. |
| Hosted PostgreSQL/Supabase schema and Render revision/runtime behavior. | **UNVERIFIED** | No production credentials or deployment access were used for this review. |

## Test evidence

The three focused suites passed: `tests/routerProvisionScripts.test.js`, `tests/provisionPoll.test.js`, and `tests/provisioningFlow.test.js` — **3 suites, 37 tests** (including the concurrent-state race). The final full Jest run passed **37 suites, 289 tests**, with **1 suite and 3 tests skipped**. Skipped tests are not counted as passing. The stale retry expectation and a wall-clock-sensitive timeout test were corrected; the latter now uses controlled timers. JavaScript `node --check`, `git diff --check`, and the Vite production build passed.

These tests include mocked HTTP/DB behavior and generated-script contract checks; they do not simulate RouterOS execution or a live WireGuard handshake. Frontend build and live database/router checks are not represented by the Jest result.

## Architecture and readiness boundary

This repair covers one execution path through Express → PostgreSQL router state → WireGuard provisioning → generated RouterOS script → heartbeat verification. Other setup routes (`routes/autoDetect.js`, `routes/mikrotikSetup.js`, `routes/setupWizard.js`, `utils/routerManager.js`) are separate paths and are not made equivalent by this repair. Their independent behavior, all other product workflows, production database state, and hosted deployment are outside this verification claim.

**Readiness:** implementation-level repair is present on the working branch; merge readiness and production deployment are **NOT VERIFIED** pending full-suite results and real-router/staging evidence.
