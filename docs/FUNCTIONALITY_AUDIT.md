# HotBando Functionality Audit

**Baseline:** `1aefdeb` on `master_02`; repository inspection and baseline Jest run on 2026-12-03.
**Status meanings:** Verified working means the scoped behavior passed a relevant test or live check. Reported working is an operator report not independently verified. Source-present is not equivalent to working. No production credentials, live provider, database, or router were used.

## Inventory

| Feature | Status | Evidence and boundary |
| --- | --- | --- |
| ClickPesa provider integration | **Reported working but not independently verified** | Operator reports it works. Source exists in `utils/clickpesa.js` and `controllers/clickpesaController.js`; no ClickPesa test is in the Jest baseline. No provider request was made. Provider behavior must be preserved. |
| ClickPesa downstream fulfillment | **Partially verified** | `services/paymentFulfillment.js` contains order lock, amount/currency checks, transaction, entitlement, and processed flag. No baseline test validates fulfillment, repeated callbacks, or provider-to-entitlement flow. No concrete provider defect established. |
| ClickPesa reconciliation | **Partially verified** | `services/paymentReconciler.js` polls recent unprocessed transactions under an in-process rate budget and calls fulfillment on paid statuses. No test verifies scheduler startup, provider limits across restarts/multiple processes, or live recovery. |
| Hotspot portal session/router identification | **Partially verified** | `tests/portalRouterIdentity.test.js` covers candidate precedence/eligibility logic; `tests/routerIdentity.test.js` covers router identity resolution. No captive-browser/router end-to-end test. |
| Customer password login | **Partially verified** | Source validates customer credentials and creates a session in `controllers/hotspotController.js`; baseline has no login test. Login response does not verify RADIUS acceptance or real internet. |
| MikroTik discovery and router management | **Partially verified** | `tests/routerDetection.test.js`, `tests/routerApproval.test.js`, `tests/provisioningFlow.test.js`, `tests/provisionPoll.test.js`, and router lifecycle/script tests pass with mocks/static checks. No physical router or RouterOS runtime was tested. |
| Router provisioning and WireGuard | **Verified for covered source contracts only** | Existing tests pass for peer allocation/sync/preflight, generated script safety, and compose mount contracts. This does not verify a deployed tunnel or customer connectivity. |
| FreeRADIUS authentication and reply attributes | **Not verifiable in the current environment** | Perl module and site config are present, but no FreeRADIUS executable, live MySQL-backed RADIUS test, or packet exchange was performed. |
| RADIUS usage accounting / quota deduction | **Source fixes and helper tests verified; live outcome unverified** | Fixed concurrent stale reads, expired paid/free bucket selection, and duplicate scheduler deductions; DB persistence failures now return a FreeRADIUS module failure. `tests/radiusAccounting.test.js` and `tests/expirySchedulerAccounting.test.js` cover these source behaviors. No MySQL-backed concurrent packet test or real NAS session was run. See `docs/FAILURE_REGISTER.md`. |
| Captive portal successful authenticated internet | **Not verifiable in the current environment** | No authorized physical router, test SIM/device, or production network access. A web session/dashboard is not proof of Access-Accept, an active HotSpot session, NAT/WAN/DNS, or traffic. |
| MB allocation from ads/admin grants | **Partially verified** | Source paths and shared balance fields exist; no full set of regression tests or live flow was run. Exact award paths need feature-level validation. |
| MB allocation from paid bundles | **Partially verified** | Shared package entitlement and fulfillment code exist, but no baseline payment fulfillment tests. A durable entitlement is not proof that RADIUS sees it or an active router session receives it. |
| Session expiry / quota enforcement / restoration | **Not verifiable in the current environment** | RADIUS replies include time and byte limits; runtime enforcement and interim accounting on RouterOS require RADIUS packet and actual session verification. |
| Frontend installation behavior | **Source-present; production behavior unverified** | `frontend/src/components/InstallApp.vue` is source; earlier commit replaced Android Chrome intent navigation with manual instructions. No browser/device check was run in this mission baseline. |
| Automated repository tests | **Verified for covered source behaviors** | Before mission changes, 16 suites passed (141 passed, 1 skipped). Final suite: 18 suites passed (148 passed, 1 skipped), including new RADIUS accounting, scheduler, and request ID checks. Most integrations remain mocked; no ClickPesa or customer internet end-to-end behavior was verified. Initial sandbox attempts were blocked from local server/process permissions; the full suite completed with the user's approval. |
| Production deployment and live database | **Not verifiable in the current environment** | No production host/DB access. Source defines MySQL, while the supplied handover says PostgreSQL and names a different repository/commit. |

## Protected integration: ClickPesa

ClickPesa is treated as reported working. No provider implementation rewrite or configuration change was made. The investigated downstream path is documented in `docs/SYSTEM_ARCHITECTURE.md` and `docs/END_TO_END_FLOWS.md`. The RADIUS accounting fixes are downstream and do not change payment provider behavior.
