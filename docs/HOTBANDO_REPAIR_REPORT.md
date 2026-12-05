# HotBando Repair Report

**Follow-up branch:** `codex/core-integrity-followup-20261203`
**Starting point:** clean `f386b2813c8c4db4907f1781fbe568ef359f0671`
**Release/deployment:** none. The mission explicitly forbids deployment; no push, merge, production change, or migration was performed.

## HBC-001 — Typed RouterOS command result

- Added `RouterOSOperationError` codes for per-write timeout, operation timeout, malformed print result, write failure, router connection failure, and explicit offline state in `utils/mikrotik.js`.
- Print deadlines now reject instead of resolving as `[]`; only a valid empty result (including RouterOS `!empty` normalization) is an empty collection.
- `getActiveSessions()` and `getHotspotUsers()` propagate read failures. Admin router handlers now preserve service `success:false` responses for active sessions, hotspot users, bindings, interfaces, and logs.
- Timeout/malformed failures no longer fall through to default hotspot profile/server selection. MAC auth setup must be verified before the user setup operation reports success.
- Router removal now verifies absence after removing rows and returns false if a session remains. Connection status distinguishes explicit DB offline from an unknown/unreachable router.

## HBC-002 — Unknown versus disconnected

- `getDeviceStatus()` requires current identity and returns HTTP 503 `connectionStatus: unknown` for missing/stale identity, RouterOS failure, or malformed session rows.
- A valid empty print or valid rows with no current MAC+IP match are the only disconnected outcomes.
- Frontend still labels the account Connected only for an active current HotSpot session. That does not assert internet reachability.

## HBC-003 — Current identity instead of historical binding

- `collectRouterCandidates()` no longer includes `user.last_router_id`.
- `/api/hotspot/session` only reuses server session router context when the saved client IP is the current request IP. It resolves the current request IP to a MAC on the selected registered router and rejects a mismatch with a reported MAC; absent/unavailable identity clears current router/MAC/on-Wi-Fi flags.
- `requireWifi` no longer promotes an old account router because its DB status is online. It requires current verified session identity and the same client IP, and clears stale session identity on mismatch.
- Login, registration, connect, status, and disconnect do not fall back to the account's historical MAC/router for current authorization or router operations.
- Active-session checks and disconnect target both current MAC and IP so an old session on the same router/MAC at a different client IP is not treated as this device.

## HBC-004 — Verified disconnect

- `removeUserFromRouter` is idempotent only when a valid RouterOS print proves the target MAC+IP absent. It removes the current target, then queries again; a remaining row is failure.
- Controller responds with 200 only after verified absence, 409 if a recheck finds it active, and 503/unknown when router state cannot be verified.
- Dashboard state changes only on a successful API response; failure leaves state unconfirmed.

## HBC-005 — RADIUS post-auth fail closed

- `post_auth()` rejects absent username, failed/empty allowance lookup, thrown DB/query errors, and no-current-allowance states.
- `authorize()` and `authenticate()` convert unexpected Perl/database exceptions into an explicit reject instead of letting an exception escape the RADIUS module.
- Valid active unlimited, active capped, and free/ad allowances retain their appropriate reply attributes. Expired paid bytes do not mask active free bytes.
- `RLM_MODULE_REJECT` is used for a definite Access-Reject. The FreeRADIUS project documents this return as an immediate reject ([FreeRADIUS module return codes](https://wiki.freeradius.org/contributing/Modules3)).

## Prior fixes preserved

The existing RADIUS accounting row-lock/delta behavior, single-writer scheduler correction, request correlation, agent tracing guide, ClickPesa implementation, and earlier audit docs were preserved. This follow-up does not change payment-provider code or schema.

## Files changed in this follow-up

`utils/mikrotik.js`, `utils/portalRouterIdentity.js`, `routes/hotspotApi.js`, `controllers/hotspotController.js`, `controllers/adminController.js`, `freeradius/perl/hotbando_auth.pl`, and regression tests under `tests/`. The five required reports are updated under `docs/`.

Evidence and acceptance boundaries are in [HOTBANDO_INCONSISTENCY_REGISTER.md](HOTBANDO_INCONSISTENCY_REGISTER.md), [HOTBANDO_REGRESSION_REPORT.md](HOTBANDO_REGRESSION_REPORT.md), and [PHYSICAL_ROUTER_TEST_PLAN.md](PHYSICAL_ROUTER_TEST_PLAN.md).

## Independent follow-up review — 2026-12-03

Review branch: `codex/independent-core-integrity-review-20261203`, based on `1753baae14c470fe4fda332968fcffe82ece08cb`.

Additional corrections in this review:

- Logout only removes a RouterOS session when the current request has verified matching MAC/router/IP; web-session teardown is independent and reports router state honestly. Removed duplicate frontend logout request.
- Ad/voucher/package router actions and delayed payment auto-connect no longer fall back to historical account device binding. Async payment connection requires a verified device marker recorded at checkout.
- Added `database/migrations/20261203_add_radius_usage_sessions.sql` for existing installations.
- Router setup now reports partial write/verification failures, verifies required hotspot/DHCP/RADIUS/accounting/NAT state, and selects legacy wireless or RouterOS 7 WiFi interface from discovery.
- A per-write RouterOS timeout now evicts and closes its cached connection.

At this review stage the remaining source findings were HBC-FU-006 and HBC-FU-008..010. The follow-up repair below addresses manager retries, session-correlated logs, ledger lifecycle, and WAN route readiness. Live infrastructure verification remains outstanding.

- Final cross-caller review found the guided setup wizard still hard-coded success after verification. Updated it to require successful hotspot/DHCP/RADIUS/accounting/NAT/WiFi checks and to mark/report failed setup truthfully. `tests/setupWizardQuickSetup.test.js` covers both verification outcomes.

## Repairs for traced provisioning/accounting findings

- `utils/routerManager.js` now converges existing address, pool, DHCP, HotSpot, NAT, DNS, filter, walled-garden, RADIUS, and local profile resources by updating one match, creating missing entries, and failing on ambiguous duplicates. It no longer clears/re-adds managed DNS and walled-garden rows on each quick setup.
- `freeradius/sql/mysql/queries.conf` leaves accounting writes to the Perl module. `freeradius/perl/hotbando_auth.pl` writes start/interim/stop logs with DBI prepared statements and bound request values, keyed by NAS, `Acct-Session-Id`, session generation, and action.
- `user_connection_logs` gains nullable NAS/session fields and a generation-aware unique key, with an upgrade migration. RADIUS accounting uses NAS-IP first for cross-router identity, creates ledger rows on Start, closes them on Stop, and the scheduler ages abandoned rows after 30 idle days and deletes closed rows after 400 days.
- `routerManager.verifyConfiguration()` requires an enabled default route. The generated provisioning script stops before changing the router when no default route exists; it does not invent or overwrite WAN addressing.

`tests/routerManagerProvision.test.js`, `tests/radiusAccounting.test.js`, `tests/expirySchedulerAccounting.test.js`, and `tests/routerProvisionScripts.test.js` cover these source contracts. RouterOS/FreeRADIUS/MySQL behavior still requires staging validation.
