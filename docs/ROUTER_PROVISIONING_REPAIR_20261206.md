# Pure HotBando owner-issued router enrollment review

**Review date:** 2026-12-06
**Repository:** `malocollective5core18-hue/pure_hotbando`
**Working branch:** `codex/core-integrity-repair-20261204`
**Base revision:** `d34e95c105d824c3032e559a5ba7004db973136d`
**Implementation commits:** `12bb314` (backend/schema), `b572b23` (UI/regression tests); documentation follows in a separate commit.
**Deployment:** NOT VERIFIED; no push or deployment was performed.

This report supersedes the earlier zero-touch description in this file. It covers the owner-issued enrollment path, PostgreSQL schema additions, admin UI, and generated RouterOS scripts; it is not an exhaustive audit of all HotBando workflows.

## Architecture and traced path

The application is an Express backend with a Vue frontend and PostgreSQL/Supabase database adapter. `index.js` mounts admin router management and public device endpoints. `adminAuth` in `middleware/authMiddleware.js` allows `admin` and `super_admin` sessions. Router identity is serial-based in `utils/routerIdentity.js`; router rows are in `mikrotiks`.

The new flow is:

1. Authenticated admin opens Routers → Site Setup, enters the physical serial, and requests an enrollment session.
2. `routerProvisioningAdmin` generates a 32-byte random secret, returns it and a bootstrap in a no-store response, and stores only its SHA-256 hash with owner, target serial/router, expiry, and state.
3. `generateBootstrapScript` checks RouterOS version, DNS and the physical RouterBOARD serial, then sends the enrollment secret in an HTTPS POST body. The endpoint checks the entered serial and atomically consumes the session while registering the router and creating its scoped credentials in the same database transaction.
4. The bootstrap accepts a wait script only after checking a keyed SHA-512 manifest. Router credentials for polling, heartbeat, management, and configuration integrity are separate per-router values; token hashes are stored for validation, and recoverable values are encrypted using `ENCRYPTION_KEY`.
5. Registration remains `pending`. `connectRouter` is the separate admin approval action. Only an approved `configuring` router can receive its full config.
6. The completion heartbeat is authenticated with the router's heartbeat token. The server marks setup configured only if WireGuard is running and reports a fresh handshake for that router's stored public key.

Relevant code: `index.js`, `middleware/authMiddleware.js`, `routes/routerProvisioningAdmin.js`, `routes/zeroTouch.js`, `routes/routerRoutes.js`, `routes/mikrotikSetup.js`, `services/routerProvisioningSessions.js`, `services/routerCredentials.js`, `utils/routerIdentity.js`, `utils/routerProvision.js`, and `utils/wireguard.js`.

## Confirmed issues and repairs

| Finding | Change | Status / evidence limit |
|---|---|---|
| Shared environment registration secret and static bootstrap could be reused across routers. | Added owner-issued 256-bit sessions, SHA-256 hash-only storage, serial binding, expiry, revoke, single-issued-session uniqueness, and atomic consumption in the registration transaction. Removed reusable bootstrap generation; old bootstrap GET returns 410. | **Implemented; unit and route tests pass.** PostgreSQL transaction behavior is not verified against a live Supabase database. |
| Router polling/heartbeat used shared or query-string credentials. | Poll and heartbeat now require HTTPS POST body credentials scoped by router and purpose. Legacy GET/query credential routes reject. | **Implemented; Supertest route tests pass.** Deployment proxy/TLS configuration was not inspected live. |
| Registration could be confused with approval/configuration. | Registration remains pending; only admin Connect authorizes config delivery; heartbeat plus a fresh server-observed WireGuard handshake is required to finish setup. Configured routers do not receive a repeated full import, and other states fail closed. | **Implemented in source; route and existing approval tests pass.** No router handshake was observed in this task. |
| Owner had no controlled secret generation/copy/revoke interface. | Site Setup now generates for the entered serial, displays/copies the secret and script once in memory, shows creation/expiry/countdown, clears on expiry/unmount, lists metadata, and permits revocation. | **Implemented; Vite build passed.** Browser-based manual UX test was not run. |
| Bootstrap had no independently authenticated response check. | Added an early SHA-512 capability check, keyed manifest, TLS certificate checking, serial check, bounded retry/size handling, temp-file cleanup on verification errors, and import only after verification. Router poll packages use the per-router config key. | **Source/generator tests pass. Exact RouterOS 7.19 behavior remains UNVERIFIED on RB2011 hardware.** |
| Remote repair used a bearer token in its URL and skipped TLS certificate validation. | Moved the token into an HTTPS POST body, store only its hash on disk, atomically claim it for one-use delivery, and enable certificate checks in RouterOS Fetch. | **Route/fetch command tests pass; no device execution.** |
| New session/credential tables were absent from the upgrade migration and initial schema. | Added the tables/indexes to the additive Supabase migration and synchronized the fresh PostgreSQL schema with it. | **Text/schema contract test passes. Migration was not executed on a live DB.** |

## Files changed

- Backend: `index.js`, `routes/routerProvisioningAdmin.js` (new), `routes/zeroTouch.js`, `routes/mikrotikSetup.js`, `services/routerProvisioningSessions.js` (new), `services/routerCredentials.js` (new), `utils/routerProvision.js`.
- Database: `supabase/migrations/20261206100000_router_provisioning_credentials.sql` (new), `supabase/migrations/20261205000000_initial_schema.sql`, `database/schema.postgres.sql`.
- Frontend: `frontend/src/views/admin/Routers.vue`.
- Tests: `tests/routerProvisioningAdmin.test.js` (new), `tests/routerProvisioningSessions.test.js` (new), `tests/routerCredentials.test.js` (new), `tests/provisionPoll.test.js`, `tests/provisioningFlow.test.js`, `tests/routerApproval.test.js`, `tests/routerProvisionRegistrationIdentity.test.js`, `tests/routerProvisionScripts.test.js`, `tests/wireguardEndpointPort.test.js`, `tests/mikrotikWriteTimeout.test.js`.
- Operator instructions and audit notes: `docs/ROUTER_ONBOARDING.md`, `docs/PHYSICAL_ROUTER_TEST_PLAN.md`, `docs/CODE_REVIEW_AND_DEPLOYMENT_PROPOSAL.md`, `docs/SECURITY_IMPROVEMENT_PLAN.md`.

## Verification evidence

Final full Jest run: **40 suites passed, 295 tests passed; 1 suite and 3 tests skipped**. The first full run found three stale contracts (registration fixture, required per-router script credential, schema sync); those were corrected and the final suite passed. `node --check` passed for the modified JavaScript modules; `git diff --check` passed.

`frontend/` Vite production build passed after the owner UI and expiry changes.

No live database URL/credentials were available. `psql` is installed but no `DATABASE_URL`, `SUPABASE_DB_URL`, or PG connection settings were present. No Docker-backed PostgreSQL instance was used. The concurrency regression test is an in-memory mock of the atomic update contract, not proof of real PostgreSQL row-lock behavior. No Render deployment or RB2011 device was available. No production performance measurements were run.

## Gate status

| Gate | Result | Evidence |
|---|---|---|
| G0 Repository discovery | PASS | Backend, Vue frontend, database adapter, auth, routes, schema, tests and deployment surfaces traced. |
| G1 Workflow understood | PASS | Owner → session → bootstrap → registration → approval → config → handshake/heartbeat path traced. |
| G2 Secret generation/storage | PARTIAL | Implementation and mocked tests; real PostgreSQL migration/transaction not run. |
| G3 Owner dashboard | PARTIAL | Vue implementation and final successful Vite build; browser/manual UX test pending. |
| G4 Registration/single-use | PARTIAL | HTTP/route tests plus mock concurrency test; live PostgreSQL verification pending. |
| G5 RouterOS bootstrap | PARTIAL | Generated-script assertions; 7.19 parsing, SHA512, TLS trust, imports, and recovery need physical test. |
| G6 Automated tests | PASS (local) | Full run: 40 suites/295 tests passed; 1 suite/3 tests skipped. Tests use mocked DB/router paths where indicated. |
| G7 Staging | UNVERIFIED | No staging credentials or deployment performed. |
| G8 Physical router | UNVERIFIED | No router configured or tested. |
| G9 Production review | BLOCKED | Depends on G2–G8 evidence and a final review. |

**Production readiness: 0%.** Defined as verified mandatory rollout gates `(G7 + G8 + G9) / 3`; none is verified, so the implementation must not be treated as production-ready. This score is distinct from local engineering progress in G0–G6.

## Risks and follow-up

- The admin session UI is admin-role scoped; the current router schema has no customer/tenant owner relation, so ownership is enforced at admin authorization and session creator scope, not router tenant membership.
- Local rate limiting uses the existing in-process limiter. It is not a distributed limit across multiple Render instances or restarts.
- Management credentials are generated, hashed/encrypted, rotated, and included in scope validation, but no separate router-management endpoint currently consumes that scope.
- The custom SHA-512 keyed manifest algorithm has generator-level consistency tests but has not been reviewed or executed on RouterOS hardware. Do not broaden compatibility claims based on desktop tests.
- Existing routers with older scripts must be upgraded through an owner-controlled process. Old agents using GET/query credentials will now be rejected.
- Generation, validation latency, successful enrollment rate, heartbeat reliability, tunnel success rate, and RB2011 resource use were **not measured**.

## Rollback

If a code regression is found before deployment, discard/revert the working-tree changes on this branch. If the additive migration is applied in staging, first roll back the application deployment; leave the two new tables in place unless the staging data owner explicitly approves dropping them. They are additive and do not require destructive rollback. Never roll back by re-enabling or distributing a shared registration secret. Production rollback instructions must be revisited against the actual deployed revision and database state.
