# HotBando Inconsistency Register

**Source-reviewed at:** `f386b2813c8c4db4907f1781fbe568ef359f0671` plus this follow-up's source changes.
**Classifications:** all HBC-001 through HBC-005 are confirmed from source; repairs are locally regression-tested. Live router/RADIUS/DB behavior remains unverified.

## HBC-001 — RouterOS print timeout was converted to an empty result

| Field | Evidence |
| --- | --- |
| Severity / category | High / RouterOS integration and API state contract |
| Workflow | Active session checks and every RouterOS print using the wrapped `conn.write()` |
| Source | `utils/mikrotik.js`, `_patchConnectionWrites`; consumers include `getDeviceStatus`, `getActiveSessions`, `getHotspotUsers`, hotspot provisioning, and admin router endpoints. |
| Expected | Valid empty print (`!empty`) returns `[]`; timeout, connection failure, or malformed result is a typed failure and cannot be interpreted as absence. |
| Actual before fix | Print timeout resolved as `[]`. `getDeviceStatus` treated it as a successful no-session result and returned HTTP 200 `disconnected`. Other helpers also swallowed errors into empty collections; some admin controllers ignored a service `success:false`. |
| Root cause / execution trace | `conn.write()` → deadline branch for commands containing `/print` → resolves `[]` → session checker sees no matching row → false disconnected. A timed-out query could also trigger fallback behavior in hotspot profile/server lookups. |
| Correction | Added `RouterOSOperationError` codes for write timeout, operation timeout, malformed response, write failure, connection failure, and explicit offline state. All command deadlines reject. Print results must be arrays. `!empty` normalization still produces a valid empty array. Session/user helpers propagate failures; admin endpoints honor failed service results; timeout-sensitive provisioning fallbacks rethrow typed failures. |
| Regression | `tests/mikrotikWriteTimeout.test.js`: non-empty/empty prints, real `!empty` channel normalization, connection error, print timeout, malformed print, late result, concurrent writes, mutation and operation deadlines; verifies session/user helpers propagate errors. |
| Status | **Confirmed, corrected, tests pass.** No real RouterOS timeout was induced. |

## HBC-002 — Missing router/MAC identity was reported as disconnected

| Field | Evidence |
| --- | --- |
| Severity / category | Medium / API state contract and UI |
| Workflow | `GET /api/hotspot/device-status` and dashboard connection indicator |
| Source | `controllers/hotspotController.js`, `getDeviceStatus`; `routes/hotspotApi.js`; `frontend/src/views/hotspot/Dashboard.vue`. |
| Expected | `active_session` only after matching RouterOS evidence; `disconnected` only after a successful, structurally valid print for a known current device/router; missing identity or query failure is `unknown`. |
| Actual before fix | Missing router or MAC returned HTTP 200 `disconnected`; the dashboard also inferred connection from entitlement and Wi-Fi/router context. |
| Correction | The endpoint returns HTTP 503 with `connectionStatus: unknown` when current identity is absent/stale, when RouterOS is unavailable, or when rows are malformed. A valid empty array or no matching MAC+IP returns `disconnected`. Dashboard status uses the endpoint result. |
| Regression | `tests/hotspotDeviceStatus.test.js` covers active, no matching row, missing/invalid/stale identity, malformed result, and router failure. |
| Status | **Confirmed, corrected, tests pass.** Active session does not prove internet access. |

## HBC-003 — Historical account binding could be reused as current device identity

| Field | Evidence |
| --- | --- |
| Severity / category | High / identity, authorization boundary, portal/API consistency |
| Workflow | Portal session → login/register → `requireWifi` → dashboard/device status/connect |
| Source | `utils/portalRouterIdentity.js`; `routes/hotspotApi.js` session and `requireWifi`; `controllers/hotspotController.js` login/register/connect; `frontend/src/stores/hotspot.js`. |
| Expected | Current router and device context must be tied to the current request/client. Router B/API failure, missing identity, or a new client IP must not fall back to Router A or the account's historical `last_router_id`/`mac_address`. |
| Actual before fix | Router candidates included the user's saved router; `/session` preserved old MAC on missing current MAC; `requireWifi` promoted a saved router binding to on-Wi-Fi when the DB said it was online; login/connect fell back to stored user MAC/router. |
| Root cause / execution trace | Second client request lacks identity or changes router → session/user fallback selects Router A → online DB status restores `onWifi` → controller may compare/use old MAC/session. |
| Correction | Historical account fields are excluded from current router candidates. Portal session observes the requesting IP's MAC through the selected registered router and stores identity/IP proof only on success. Missing/mismatching observation clears current identity. `requireWifi`, login/register, connect, device status, and disconnect require current verified session context and matching current IP. Active session matching uses both MAC and client IP. |
| Regression | `tests/hotspotPortalIdentityFlow.test.js` covers prior Router A state followed by a different device on Router B, Router B observation failure, outside/changed IP, spoofed MAC mismatch, and `requireWifi` rejection without restoring history. `tests/hotspotDeviceStatus.test.js` confirms a stale active session on a different IP is not the current device. |
| Status | **Confirmed, corrected, tests pass.** Router identity/header authenticity and proxy/IP assumptions still require deployment review. |

## HBC-004 — Disconnect could report success without a verified RouterOS result

| Field | Evidence |
| --- | --- |
| Severity / category | Medium / session lifecycle and API response |
| Workflow | Dashboard disconnect → `POST /api/hotspot/disconnect` → RouterOS active session removal |
| Source | `controllers/hotspotController.js`, `disconnect`; `utils/mikrotik.js`, `removeUserFromRouter` / `_removeUserFromRouterImpl`; dashboard `toggleConnection()`. |
| Expected | Already absent is idempotent success only after a valid empty/current session query. A removal is successful only after a follow-up query confirms the target session absent. Remaining active is not disconnected; RouterOS failure is unknown. Only the current client MAC+IP is removed. |
| Actual before fix | Controller ignored the service's boolean result and returned success. Service returned true after issuing removals without verifying the session disappeared. |
| Correction | Service verifies initial absence and post-removal absence; current-client disconnect filters by MAC and IP. Controller returns verified success, HTTP 409 when recheck finds the session active, or HTTP 503/unknown when verification fails. The frontend only clears state after successful response. |
| Regression | `tests/mikrotikDisconnect.test.js` covers idempotent absence, removal+verification, same MAC at a different IP, remaining session, and print failure. `tests/hotspotDisconnect.test.js` covers API success, active, unknown, idempotent recheck, and missing current identity. |
| Status | **Confirmed, corrected, tests pass.** No physical router disconnect was performed. |

## HBC-005 — RADIUS post-auth returned OK without a current allowance

| Field | Evidence |
| --- | --- |
| Severity / category | High / FreeRADIUS authorization and quota enforcement |
| Workflow | `authorize()` → authentication → `post_auth()` → reply attributes / Access-Accept |
| Source | `freeradius/perl/hotbando_auth.pl`, `_find_entitled_user`, `_load_allowance`, `authorize`, `post_auth`; `freeradius/sites-available/hotbando`. |
| Expected | No DB allowance row, a failed lookup, expired entitlement with zero free balance, or zero allowance must reject. Active unlimited packages remain accepted with session timeout and no byte cap. Capped paid/free packages receive the correct remaining byte cap. |
| Actual before fix | `post_auth()` returned `RLM_MODULE_OK` if `_load_allowance()` returned undef, potentially continuing post-auth without expected limits. A user could also expire between authorize and post-auth and receive no quota attribute. |
| Root cause / execution trace | Initial authorize succeeds → allowance reload fails or shows expired/zero state → post-auth returns OK with no attributes → later SQL continues. |
| Correction | Post-auth traps lookup errors, rejects missing/zero allowance, and revalidates current paid time/data or free bytes before emitting reply attributes. Free bytes remain usable after paid expiry; active unlimited is preserved. |
| Regression | `tests/radiusPostAuth.test.js`: DB unavailable at authorize/post-auth, thrown query, missing user, zero balance, expired paid, active capped, active unlimited, free/ad balance, and expired paid plus free. Official FreeRADIUS module return-code documentation states `RLM_MODULE_REJECT` immediately rejects. |
| Status | **Confirmed, corrected, tests pass.** No FreeRADIUS daemon or Access-Accept/Reject packet exchange was run. |

## Historical findings retained

The three prior accounting findings remain in [FAILURE_REGISTER.md](FAILURE_REGISTER.md): concurrent stale accounting reads; paid/free bucket mismatch; and duplicate scheduler deduction. Their source fixes and earlier tests remain intact. ClickPesa provider behavior remains protected and unmodified.

## Independent follow-up review — 2026-12-03

This section reviews target commit `1753baae14c470fe4fda332968fcffe82ece08cb` on the review branch `codex/independent-core-integrity-review-20261203`. It is four commits ahead of `origin/feature/hotbando-logic-reliability` and has no commits behind that base. Findings below extend the earlier HBC-001..005 review; they are separate IDs to preserve history.

### HBC-FU-001 — Logout could act on an account's historical device

- **Severity/status:** High; repaired in this review, regression tests added.
- **Evidence/root cause:** `routes/hotspotApi.js` and `routes/captivePortal.js` previously used `user.mac_address` and `last_router_id` without tying them to this request's verified client IP. A logout from device B could therefore remove device A's RouterOS session.
- **Repair:** Added `utils/hotspotLogout.js`; RouterOS removal requires current verified portal identity, matching IP, valid MAC and router. Web session destruction proceeds even if RouterOS is unavailable and reports disconnect status as disconnected/unknown/not attempted. Removed the duplicate GET logout sent by the frontend store after its POST.
- **Regression:** `tests/hotspotLogout.test.js`, `tests/hotspotCurrentTarget.test.js`; final test results are recorded in the regression report.

### HBC-FU-002 — Entitlement and delayed payment flows could target a historical router

- **Severity/status:** High; source paths repaired, regression coverage added.
- **Evidence/root cause:** Ad completion, voucher/package activation, and delayed ClickPesa fulfillment could use a user's saved MAC/router as if it identified the current client.
- **Repair:** Router actions now require current portal identity. Checkout records whether its device target was verified at initiation; asynchronous fulfillment only auto-connects a verified checkout target and does not revive old orders using account history. Public/session user payloads no longer expose historical binding as current-session identity.
- **Regression:** `tests/hotspotCurrentTarget.test.js`, `tests/paymentFulfillmentIdentity.test.js`, and the portal identity flow test. Provider callbacks/live fulfillment were not exercised.

### HBC-FU-003 — Existing database upgrades lacked the RADIUS usage ledger

- **Severity/status:** High for installations upgrading an existing database; migration added, live application unverified.
- **Evidence/root cause:** Fresh schema defines `radius_usage_sessions` and Perl accounting writes it, but no upgrade migration created the table. Existing installations do not necessarily rerun the initial schema.
- **Repair:** Added idempotent `database/migrations/20261203_add_radius_usage_sessions.sql`, aligned to the schema. `tests/radiusAccounting.test.js` checks the required columns and uniqueness contract.
- **Limit:** No MySQL instance was available to apply or verify the migration.

### HBC-FU-004 — Router provisioning could claim success without a complete configuration

- **Severity/status:** High; success and verification logic repaired, mocked tests added.
- **Evidence/root cause:** `utils/routerManager.js` treated any successful write as overall success and marked a router configured before read-back verification. Auto-detect quick setup also returned success when verification failed. The hotspot profile omitted RADIUS accounting/interim settings even though Perl usage accounting depends on accounting updates.
- **Repair:** Partial writes now fail truthfully; provisioning remains `configuring` until verification; quick setup marks failed on failed verification. Verification checks active hotspot/DHCP, RADIUS attached to the active profile, accounting/interim update, and masquerade. Profiles set accounting/interim values.
- **Regression/limit:** `tests/routerManagerProvision.test.js`; mock RouterOS only, no device firmware/hardware test.

### HBC-FU-005 — Quick setup assumed a legacy wireless interface name

- **Severity/status:** Medium; RouterOS v6/v7 interface selection added with mock coverage.
- **Evidence/root cause:** Quick setup assumed `wlan1`; many RouterOS v7 devices expose `wifi1` through the newer WiFi menu.
- **Repair:** Setup discovers interfaces and falls back from legacy wireless menu to RouterOS 7 WiFi menu on a typed unsupported-command error; it carries the selected interface into configuration and verification.
- **Regression/limit:** RouterOS 7 fake-response test in `tests/routerManagerProvision.test.js`; hardware variation remains unverified.

### HBC-FU-006 — Manager provisioning is not safe to rerun

- **Severity/status:** High operational risk; manager quick-setup retry defect repaired locally, generated-script operational behavior still needs device validation.
- **Evidence/root cause:** Manager quick setup previously issued repeated address, pool, DHCP, hotspot, firewall, RADIUS and DNS additions. A repeat could encounter duplicate rows.
- **Repair:** `utils/routerManager.js` now reads each managed resource, updates exactly one match, creates absent resources, and fails on ambiguous duplicates. Managed DNS and walled-garden records are reconciled without delete/recreate. Local hotspot user profiles are updated by ID. Quick setup verification now also requires a default route.
- **Regression:** `tests/routerManagerProvision.test.js` seeds existing managed rows and calls configuration twice; it asserts core resource menus use set/update and do not add duplicates. Partial write failure and ambiguous identities fail truthfully.
- **Limit:** RouterOS fakes cannot establish version-specific semantics or interruption/reconnect behavior on physical v6/v7 devices. The separate generated full provisioning script removes/recreates some HotBando-owned resources; rerunning it can interrupt service and still needs a staged router test.

### HBC-FU-007 — Timed-out RouterOS connection could remain cached

- **Severity/status:** Repaired in this review; regression added.
- **Evidence/root cause:** A timed-out `conn.write()` previously rejected its caller while leaving the same possibly wedged connection available for later operations.
- **Repair:** On per-write timeout, the connection is removed from the service cache and closed. Ordinary typed command failures do not invalidate it, preserving intentional fallback across RouterOS menus.
- **Regression:** `tests/mikrotikWriteTimeout.test.js` asserts eviction and close on timeout.

### HBC-FU-008 — RADIUS SQL connection logs correlate by MAC only

- **Severity/status:** Medium data-integrity issue; repaired in source and migration, runtime query behavior unverified.
- **Evidence:** Prior queries selected the latest connect log by MAC and inserted duplicate connect/disconnect rows on retries.
- **Repair:** The SQL query file no longer interpolates request attributes. `freeradius/perl/hotbando_auth.pl` writes connection logs with DBI prepared statements and bound values, keyed by NAS, `Acct-Session-Id`, session generation, and action. Start/stop inserts are idempotent; interim packets update the matching connect row. Fresh schema and upgrade migration add these keys.
- **Regression:** `tests/radiusAccounting.test.js` checks prepared placeholders and bound request values, session keys, fresh schema, and migration. FreeRADIUS and MySQL are unavailable, so database execution and duplicate-packet behavior have not been integration-tested.

### HBC-FU-009 — Usage ledger retention and NAS key uniqueness need deployment policy

- **Severity/status:** Medium operational concern; bounded retention and cross-NAS key collision mitigation implemented; NAS timestamp behavior and fleet impact remain unverified.
- **Repair:** Accounting identity now prefers `NAS-IP-Address` and falls back to a namespaced `NAS-Identifier`; keys are 256 characters. Accounting start creates the session ledger row, stop marks it closed. A reused ID increments its generation only on a new Start with an `Event-Timestamp` newer than the prior close time; stale Start packets fail and are retried rather than reopening/debiting the old session. The scheduler marks rows idle for 30 days as abandoned and deletes closed rows after 400 days; indexes support cleanup. This bounds stale-row retention to approximately 430 days.
- **Regression:** `tests/radiusAccounting.test.js` checks key selection/lifecycle fields; `tests/expirySchedulerAccounting.test.js` verifies cleanup windows and daily throttling.
- **Limit:** Session ID reuse safety depends on NAS `Event-Timestamp` being present and trustworthy for restarted sessions. The code rejects ambiguous reuse without a newer timestamp. No live NAS behavior, row volume, or delayed-packet horizon was available to validate this policy.

### HBC-FU-010 — Provision script does not configure WAN/default route

- **Severity/status:** Explicit deployment prerequisite; code now fails fast/withholds ready status, but WAN service remains unverified.
- **Evidence:** `utils/routerProvision.js` declares `wanIface="ether1"` but only uses it in displayed information; this generated provisioning path does not configure a WAN address or default route.
- **Repair:** Generated import now stops before changing configuration unless an enabled IPv4 default route exists. Manager verification requires a default route before marking setup configured; audit/docs state operators must configure WAN addressing/routing first.
- **Limit:** The route check proves only a route entry, not WAN reachability, DNS, NAT forwarding, or public internet access. No WAN values are guessed or overwritten.

## Follow-up evidence index and classifications

| Finding | Classification / severity | Exact source and function | Reproduction and user/system impact | Regression and verification |
| --- | --- | --- | --- | --- |
| HBC-FU-001 | **CONFIRMED**, High | `utils/hotspotLogout.js:8-31` `currentPortalIdentity`, `:38-66` `logoutHotspotSession`; callers `routes/hotspotApi.js:357-359`, `:392-394`, `routes/captivePortal.js:78-80`. | Before repair, both hotspot logout paths called RouterOS removal with account history, without current IP. Reproduce device A stored on account, then logout from B; prior path could remove A. | `tests/hotspotLogout.test.js` (13 cases) and `tests/hotspotCurrentTarget.test.js` (3 cases) pass in full Jest run. Tests cover both methods, history-only identity, device B vs A, router failure, destroy failure, and repeated logout. |
| HBC-FU-002 | **CONFIRMED**, High | `controllers/hotspotController.js:57-62`, `:903-919`, `:1498-1522`, `:1620-1645`; `controllers/clickpesaController.js:152-165`; `services/paymentFulfillment.js:82-95`. | Before repair, entitlement router actions and asynchronous payment fulfillment could select historical MAC/router. Reproduce a customer whose old Router A binding differs from verified current Router B; the old fallback targeted A. | `tests/hotspotCurrentTarget.test.js`, `tests/paymentFulfillmentIdentity.test.js`, `tests/hotspotPortalIdentityFlow.test.js` pass. Payment provider/DB integration remains unverified. |
| HBC-FU-003 | **CONFIRMED**, High upgrade risk | `database/migrations/20261203_add_radius_usage_sessions.sql:1-17`; fresh schema `database/schema.sql:231-244`; Perl write path in `freeradius/perl/hotbando_auth.pl` (`accounting`). | Prior migration set lacked this table although upgraded instances may not re-run `schema.sql`; applying accounting on such an instance would fail at ledger write. | Static schema/migration contract test in `tests/radiusAccounting.test.js` passes. Applying DDL against MySQL and performing an accounting write are required regression checks but unavailable (server socket absent). |
| HBC-FU-004 | **CONFIRMED**, High | `utils/routerManager.js` `configureRouter`/`verifyConfiguration`; `routes/autoDetect.js` quick setup. | Prior success expression accepted partial writes and status changed before read-back. RADIUS accounting was also omitted. | `tests/routerManagerProvision.test.js` (6 cases) and `tests/setupWizardQuickSetup.test.js` cover truthful failures, required configuration, and quick-setup response. RouterOS fake only. |
| HBC-FU-005 | **CONFIRMED**, Medium | `utils/routerManager.js:121-145`, `:405-425` `configureRouter`; `routes/autoDetect.js:182-189`. | Quick setup supplied `wlan1`; a RouterOS 7 radio named `wifi1` was not selected by old logic, so SSID/setup could target a nonexistent interface. | RouterOS 7 fake case in `tests/routerManagerProvision.test.js` passes. Physical firmware behavior remains unverified. |
| HBC-FU-006 | **CONFIRMED prior behavior; repaired in manager path**, High operational risk | `utils/routerManager.js:76-136` resource reconciliation and `configureRouter`; generated script in `utils/routerProvision.js` is a separate import path. | Before repair, repeated setup attempted duplicate adds. Existing-resource test now runs setup twice and asserts managed resources are updated rather than re-added. | `tests/routerManagerProvision.test.js` passes. Generated script still replaces some owned configuration; interruption/re-import behavior requires physical v6/v7 validation. |
| HBC-FU-007 | **CONFIRMED**, Medium | `utils/mikrotik.js:89-118` `_invalidateConnection` and `_patchConnectionWrites`. | A timed-out promise previously left a potentially wedged socket cached. Reproduce with a never-settling mock and assert eviction/close before the next operation. | `tests/mikrotikWriteTimeout.test.js` timeout eviction case passes; whole timeout suite passes in full run. Live socket behavior unverified. |
| HBC-FU-008 | **CONFIRMED prior behavior; repaired in source/schema**, Medium data integrity | `freeradius/perl/hotbando_auth.pl` prepared log writes; `database/schema.sql` and lifecycle migration. | MAC-only correlation could mix concurrent sessions. Bound statements and NAS/session/generation/action uniqueness make connect/disconnect retries idempotent. | `tests/radiusAccounting.test.js` checks binding and schema contracts. FreeRADIUS parser and MySQL execution remain unverified. |
| HBC-FU-009 | **STRONGLY SUPPORTED; mitigated**, Medium operational concern | `freeradius/perl/hotbando_auth.pl` accounting key/lifecycle; `utils/expiryScheduler.js` cleanup; schema/migration indexes. | NAS-IP is preferred, with namespaced NAS-Identifier fallback. Rows idle 30 days are closed; closed rows are purged after 400 days. Reuse advances session generation only when a newer Event-Timestamp proves a new session. | `tests/radiusAccounting.test.js` and `tests/expirySchedulerAccounting.test.js` pass. NAS behavior and database operation remain unverified. |
| HBC-FU-010 | **CONFIRMED source behavior; guarded prerequisite**, Medium deployment dependency | `utils/routerProvision.js` generated import preflight; `utils/routerManager.js` `verifyConfiguration` default-route check. | WAN configuration remains operator-managed. Provisioning now stops before changes if no enabled IPv4 default route exists, and setup cannot report configured without one. | `tests/routerProvisionScripts.test.js` and `tests/routerManagerProvision.test.js` pass. Route presence does not establish internet connectivity; no physical router/client test. |

## Merge gate ledger

- **G0 repository integrity:** pass. Correct repository and isolated branch; target SHA and base relation recorded in the audit report; no unrelated files were modified.
- **G1 architecture understanding:** pass for the reviewed portal/logout/payment/RADIUS/router provisioning paths, with live-runtime components explicitly bounded.
- **G2 root cause:** pass for source-confirmed findings; physical deployment consequences are separated as unverified.
- **G3 repair integrity:** source changes are narrowly scoped; full local suite passes. Hardware compatibility remains unverified.
- **G4 tests:** local Jest/build/syntax/diff checks pass. Live DB/daemon/device checks blocked by unavailable infrastructure, not by test failure.
- **G5 cross-component consistency:** improved for current device target, checkout marker, RADIUS accounting settings, NAS/session log keys, ledger lifecycle, and route readiness.
- **G6 operational safety:** logout cannot target account history; manager setup reconciles managed resources and fails on ambiguous duplicates. Generated full-script re-import and customer internet path still require device tests.
- **G7 completion:** source integrity repairs and the quick-setup false-success fix were integrated into `master_02`. Physical RouterOS/WAN behavior and the DigitalOcean deployment commit remain unverified; see `HOTBANDO_MERGE_READINESS.md`. This does not certify general production readiness.

### HBC-FU-011 — Guided setup returned success after failed verification

- **Classification/severity:** CONFIRMED source defect; High (provisioning false success).
- **Exact source/function:** `routes/setupWizard.js` POST `/quick-setup/:routerID` handler; verification call and response block (reviewed lines 221-267 after this repair).
- **Root cause and path:** `configureRouter()` returned success when writes completed; the wizard called `verifyConfiguration()` but hard-coded `success: true` in its HTTP response and omitted the radio/interface requirements. A setup with missing required RouterOS state could therefore be shown as ready.
- **Impact:** An admin could proceed with incomplete hotspot provisioning.
- **Reproduction:** Mock successful writes and `verifyConfiguration({configured:false})`; the pre-repair response was success. The new route regression test reproduces the verification-failure branch.
- **Correction:** Wizard now verifies required RADIUS, accounting, NAT, hotspot/DHCP and selected WiFi/SSID; returns `success:false`, marks setup failed, and includes the failed verification details when any check fails.
- **Regression/verification:** `tests/setupWizardQuickSetup.test.js` covers failed and successful verification outcomes; full Jest result is recorded below after final run.

### Account expiry scheduler boundary (reviewed, not changed)

`utils/expiryScheduler.js`, `disconnectExpiredUsers()` uses the account's stored MAC/router to enforce package expiry and removes active rows matching that MAC. This is separate from user-initiated logout and appears to enforce an account-level entitlement. **Classification: UNVERIFIED policy question, not a confirmed defect.** If one account is intended to retain multiple simultaneous devices, confirm whether expiry should revoke every account session or only the stored device. No live multi-device policy evidence was available.
