# HotBando End-to-End Flows and Verification Boundaries

**Source baseline:** `1aefdeb`. This file records source-code paths and explicitly separates them from live network proof.

## 1. Paid package and entitlement

```text
Vue package checkout
  → POST /api/clickpesa/pay (routes/clickpesa.js)
  → controllers/clickpesaController.initiatePayment
  → utils/clickpesa.js (provider request)
  → clickpesa_transactions row
  → verified webhook / status-confirm / payment reconciler
  → controllers/clickpesaWebhookController or processAndActivate
  → services/paymentFulfillment.fulfillClickPesaPayment (order row FOR UPDATE)
  → utils/packageEntitlement.extendUserPackage (user entitlement update)
  → payments row + processed transaction state
  → optional best-effort RouterOS auto-connect after commit
```

Expected durable state for a paid capped package: the order is processed once, the payment row exists, `users.usage_until` is extended, and both `paid_data_limit_bytes` and `paid_bytes_remaining` reflect the entitlement. Repeated webhook/status processing should not grant the same package twice. No baseline test or live provider transaction proves these postconditions. ClickPesa provider code is protected and unchanged.

## 2. Ad-earned MB / free bytes

Source award path starts at `controllers/hotspotController.js` ad endpoints (`getAd`, `completeAd`) and uses `utils/adPolicy.js` for eligibility/reward policy. Registration initializes `users.free_bytes` using `default_free_data_mb` (with a legacy fallback) in `controllers/hotspotController.register`. The exact durable postcondition is a change to the customer's free allowance with an eligible ad-view/grant record; a visible ad completion alone is not sufficient. The baseline test suite contains no ad award/accounting integration test.

## 3. Admin grants and pending gifts

Admin grant code and `utils/pendingGrants.js` write or claim entitlements. Claims may occur after a device/router is associated, including from hotspot login. Verify the specific admin route and model before debugging an individual grant. Required postcondition is one durable customer allowance and a corresponding auditable grant/payment event; no live admin grant was performed.

## 4. Portal detection and application session

```text
MikroTik HotSpot redirect (router_id / client context)
  → GET /hotspot Vue SPA
  → frontend/src/stores/hotspot.js init
  → GET /api/hotspot/session (routes/hotspotApi.js)
  → active mikrotiks lookup + MAC/router resolution
  → Express session: mac, routerID, location, onWifi
  → POST /api/hotspot/login (hotspotController.loginUser)
  → credential validation + router/MAC binding + session regeneration
  → best-effort RouterOS user update
  → frontend dashboard refresh/navigation
```

The `onWifi` flag is an application inference based on registered router context/session, not a router's active authenticated HotSpot session. `loginUser` can return success even when its best-effort router update fails. Verify router login and active session independently.

## 5. Router and RADIUS authentication

```text
Client attempts MikroTik HotSpot login
  → RouterOS selects local or RADIUS authentication per generated profile
  → Access-Request to configured NAS/RADIUS endpoint:1812
  → freeradius/sites-available/hotbando authorize → Perl entitlement lookup
  → phone PAP authenticate (Perl crypt) or MAC Auth-Type Accept
  → post-auth Perl loads current allowance and emits timeout/byte-limit attributes
  → Access-Accept or Access-Reject
  → RouterOS creates or refuses active HotSpot session
```

Check the actual installed profile and `use-radius`/`mac-auth-mode`; different setup paths may generate different settings. Use `radclient`/FreeRADIUS debug only in an authorized test environment. A portal redirect, application login, or Access-Accept alone does not prove a working active session or internet traffic.

## 6. Customer internet path after authentication

The application configures some HotSpot, DHCP, DNS, RADIUS, firewall, and NAT resources in generated scripts (`utils/routerProvision.js`). RouterOS then assigns the client IP and routes allowed traffic; actual internet access additionally depends on bridge/radio state, WAN interface, default route, DNS, firewall forwarding, NAT, upstream connectivity, and HotSpot walled-garden rules. Those runtime state and traffic are outside this source checkout. Verification requires an authorized test router and client to observe IP, active session, forwarding, DNS, and actual traffic.

## 7. Usage accounting and quota deduction

```text
MikroTik interim-update / stop (configured 30s interval)
  → FreeRADIUS accounting listener:1813
  → SQL module (configured in hotbando virtual server)
  → Perl accounting() for Interim-Update / Stop
  → unique key (NAS identity, Acct-Session-Id) in radius_usage_sessions
  → cumulative input/output counters converted to positive deltas
  → delta deducted from paid_bytes_remaining, then free_bytes
  → updated allowance used in the next RADIUS authorization response
```

The schema has a unique per-session key and is intended to make repeated counters idempotent. This branch adds row locks for the prior session counters and the shared user balance, and calculates paid/free deductions from the same entitlement state used by authorization. Expired paid bytes are preserved while the currently authorized free balance is deducted. The application expiry scheduler no longer subtracts the same disconnect bytes a second time; the Perl handler is the single balance-deduction path. DBI SQL errors now roll back and return `RLM_MODULE_FAIL`; FreeRADIUS defines this as a module failure that does not reply, allowing the NAS to retry accounting ([FreeRADIUS rlm_perl return codes](https://wiki.freeradius.org/modules/Rlm_perl)). Findings are registered as `HB-RADIUS-ACCOUNTING-001`, `002`, and `003`. Unit tests exercise the Perl calculation helper, scheduler behavior, and source contracts; a real concurrent MySQL/FreeRADIUS test is still needed to verify runtime locking and retries.

## 8. Quota exhausted / package restoration

At authorization, `hotbando_auth.pl` rejects users with no active entitlement and sets `Mikrotik-Total-Limit` for capped paid data or available free bytes. `Session-Timeout` represents remaining package duration. Once accounting deducts to zero, a later authorization should reject or permit a separate eligible allowance. Additional package activation updates the same user fields and can attempt a best-effort router update after commit. The repo does not prove RouterOS terminates an already-established session exactly at the refreshed quota or restores it after top-up. Test via RADIUS exchange plus active RouterOS session and real traffic.

## 9. Router discovery / management

Owner-issued, serial-bound enrollment session → `routes/zeroTouch.js` validates router facts and consumes the one-time credential → `utils/routerProvision.js` stores stable identity and credentials → authenticated HTTPS/HMAC request from Render to the Ubuntu host agent → peer-preserving host watcher applies the peer → router polls over certificate-verified HTTPS and imports configuration → authenticated heartbeat plus a fresh host-observed WireGuard handshake marks it online. Agent failures leave the router pending; the next authenticated poll retries. Jest covers local state transitions and failure gates, but does not prove Render-to-host reachability or a physical router handshake.

## Evidence required for a verified customer session

For one authorized test device, correlate timestamps and safe IDs across: DHCP lease, router ID and client MAC/IP, portal request, application login, RADIUS Access-Request and Access-Accept, active MikroTik session, DNS resolution, successful internet request, RADIUS Accounting Start/interim/Stop counters, and matching before/after database bytes. Repeat with zero/expired quota and after a new eligible grant. None of those live production observations were available for this audit.
