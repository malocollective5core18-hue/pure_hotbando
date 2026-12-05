# HotBando Core Integrity Repair Report

**Repository:** `roberttaliguli-byte/hotbando`
**Repair branch:** `codex/core-integrity-repair-20261204`
**Starting commit:** `5927a6bcf76ddf151523f5901de53b537dccd094`
**Review date:** 2026-12-04
**Current status:** **INTEGRATED into `master_02`; physical RouterOS behavior and DigitalOcean deployment remain UNVERIFIED.**

This report records source-code repairs for the six requested integrity areas. It separates source-backed fixes and test evidence from behavior that still needs a physical RouterOS or production-like environment.

## Findings and source repairs

| Finding | Status | Root cause and repair evidence |
| --- | --- | --- |
| MySQL 8.0 migrations | **FIXED; MySQL 8.0.46 integration passed** | `database/migrations/001-business-fixes.sql` verifies required columns and rejects same-name indexes with a different shape. `20251029_add_reseller_router.sql` and `20251029_onboarding_financing.sql` check table/column existence before DDL. `20261203_harden_radius_session_lifecycle.sql` replaces unsupported conditional-column syntax with `information_schema` procedures and validates lifecycle index definitions. `20261204_identity_and_radius_event_order.sql` adds guarded router-serial and RADIUS event-order columns/indexes. Fresh schema is aligned in `database/schema.sql`. Full migrations executed on MySQL 8.0.46; guarded migrations and both RADIUS upgrade migrations reran on fresh and legacy schemas. Revised `001-business-fixes.sql` also applied twice successfully to MySQL 8.0.46. |
| RADIUS identity and false success | **FIXED in source; actual MySQL/DBI integration passed** | `freeradius/perl/hotbando_auth.pl::accounting` requires NAS address/identifier, session ID, username and valid event timestamp; no `unknown-nas` identity is created. It returns `RLM_MODULE_FAIL` for missing identity, unresolved customer/NAS, or persistence errors. Customer resolution checks phone and normalized MAC together; a 12-digit Tanzania phone number is no longer misclassified as a MAC. Connection-log writes must persist in the same transaction; missing Interim or connect-log state fails for retry. |
| RouterOS resource ownership and retries | **PARTIALLY FIXED — RouterOS behavior UNVERIFIED** | `utils/routerManager.js::configureRouter` now classifies same-identity rows as owned, legacy-marker adoptable, conflicting, or unrelated. Only owned or explicitly known legacy-marker rows are updated; a lookalike without an ownership marker fails safely. The manager creates missing resources and updates identified resources by RouterOS `.id`; required write failures appear in `failed`. Repeated setup regression exercises a stateful RouterOS fake. No physical RouterOS was available. |
| Quick-setup router identity | **PARTIALLY FIXED — hardware readback UNVERIFIED** | `utils/mikrotikDetector.js::verifyMikrotik` reads RouterBOARD serial. `utils/routerIdentity.js::routerIdFromSerial` derives a stable ID from the normalized serial. `utils/routerManager.js::registerVerifiedRouter` resolves existing serials, rejects requested-ID and host conflicts, and relies on a generated normalized-serial unique index in `database/schema.sql` plus migration `20261204_identity_and_radius_event_order.sql`. `routes/autoDetect.js`, `routes/setupWizard.js`, `routes/mikrotikSetup.js`, `routes/routerFleet.js`, `utils/routerProvision.js::registerRouter`, and `controllers/adminController.js::addRouter` now require stable serial identity for registration. Router-fleet discovery now reads the board serial through the selected collector instead of persisting a generated ID. |
| WAN preflight consistency | **PARTIALLY FIXED — WAN connectivity UNVERIFIED** | `utils/mikrotikDetector.js::verifyMikrotik`, `utils/routerManager.js::inspectWanRoute` and `configureRouter`, `routes/autoDetect.js`, `routes/setupWizard.js`, `routes/mikrotikSetup.js`, and `utils/routerProvision.js::generateProvisionScript` distinguish a default route from an enabled active route. Setup checks readiness before configuration changes, and does not invent or overwrite customer WAN values. An active route is not evidence of working internet connectivity. |
| RADIUS session generations | **FIXED** | `freeradius/perl/hotbando_auth.pl::accounting` serializes updates with session/customer row locks and stores `user_id`, start timestamp, last event timestamp/status/counters, and generation. Duplicate identical events are idempotent; older events are acknowledged as no-op only when timestamp proves they are stale; conflicting same-timestamp packets fail; a newer Start cannot replace an active generation; reused IDs advance only after a newer Start once the prior generation ended. Real DBI tests covered missing identity, unknown NAS, duplicate packets, stale/out-of-order packets, ambiguous active Start, same-ID generation reuse, Stop, and customer byte balances. |

## Verification evidence

| Check | Result |
| --- | --- |
| Focused router, identity, and Perl accounting Jest regressions | **PASS:** 21 tests across 3 suites. |
| Frontend production build | **PASS:** Vite 5.4.21 build completed successfully. |
| Changed JavaScript syntax | **PASS:** `node --check` for router manager/identity/detector/provisioning, setup routes, and admin controller. |
| Perl syntax | **PASS:** `perl -I freeradius/perl -c` for `hotbando_auth.pl` and `HotBandoAccounting.pm`. |
| Full Jest suite | **PASS:** 239 passed, 3 skipped, 242 total across 33 suites. |
| MySQL 8.0.46 migration/accounting integration | **PASS, in two runs:** all migrations and guarded/legacy repeat runs passed on 8.0.46; real Perl/DBI accounting packet integration passed on the already-migrated disposable schema after the 12-digit phone fix. |
| `git diff --check` | **PASS** after final source edits; rerun after any further edits. |
| Physical RouterOS provisioning, real WAN, and customer internet traffic | **UNVERIFIED:** no physical device or staging WAN was available. RouterOS fakes are regression coverage, not proof of device behavior. |

## Integration status

The original repair branch was integrated into `master_02` at merge `4f08c2f8c19d927ffd50aedf8eca9ca88f2ee7d1`, after the quick-setup false-success and unsafe replacement defect was repaired in `fb1cd1ecc83c8a8d1638b1c717bc69a2cea38e80`. The merged validation and current deployment limitations are recorded in [HOTBANDO_PROTOTYPE_INTEGRATION_20261204.md](HOTBANDO_PROTOTYPE_INTEGRATION_20261204.md). Physical RouterOS, real WAN, customer traffic, and DigitalOcean deployment status remain explicitly **UNVERIFIED**. This source-level report does not claim general production readiness.
