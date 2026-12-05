# HotBando Regression Report

**Date:** 2026-12-04 (client time)
**Branch:** `codex/independent-core-integrity-review-20261203`

## Verification

- `npm test -- --runInBand` — passed: 24 suites, 195 tests passed, 1 skipped, 0 failed.
- Focused HBC regression set — passed: 6 suites, 45 tests.
- `npm run build` in `frontend/` — passed (`vite v5.4.21`, 174 modules transformed).
- Perl syntax checks for `freeradius/perl/hotbando_auth.pl` and `HotBandoAccounting.pm` — passed.
- JavaScript syntax checks for the changed JavaScript files — passed.
- `git diff --check` — passed.

The Jest suite was run with the user's previously granted local-process permission.

## Verification boundaries

RouterOS behavior is mocked in Jest. The local MySQL socket was unavailable, and `freeradius`/`radclient` are not installed in this workspace. Live database, FreeRADIUS, physical-router, and deployed-user verification therefore remain outstanding. No production deployment or live network/hardware verification was performed.

See [PHYSICAL_ROUTER_TEST_PLAN.md](PHYSICAL_ROUTER_TEST_PLAN.md) for the router acceptance steps.

## Independent follow-up verification — 2026-12-03

On review branch `codex/independent-core-integrity-review-20261203`:

- `npx jest --runInBand` — passed: 29 suites, 229 tests passed, 1 skipped, 0 failed (final run after all traced-source repairs).
- Follow-up targeted regressions for logout identity, router targeting, delayed payment fulfillment, manager retry reconciliation, default-route readiness, generated script preflight, setup wizard verification, portal identity, disconnect, RADIUS authorization/accounting/session logging, ledger cleanup, and RouterOS timeout were included in the full suite; focused runs passed.
- `npm run build` in `frontend/` — passed (`vite v5.4.21`, 174 modules transformed).
- `PERL5LIB=freeradius/perl perl -c freeradius/perl/hotbando_auth.pl` — passed.
- `PERL5LIB=freeradius/perl perl -c freeradius/perl/HotBandoAccounting.pm` — passed.
- `node --check` on changed router manager, expiry scheduler, provisioning, setup wizard, and affected test files — passed.
- `node --check` for changed JavaScript modules and `git diff --check` — passed.

The Jest run used the previously authorized local process and HTTP test-server permissions. RouterOS behavior remains mocked. Neither RADIUS migration was applied; `mysqladmin ping` cannot connect to the local MySQL socket. No FreeRADIUS daemon/radclient or physical RouterOS device was available, and no live payment callback or internet traffic test was performed. The FreeRADIUS SQL query config was checked statically but could not be parsed by a running daemon.
