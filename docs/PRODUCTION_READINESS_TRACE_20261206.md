# Pure HotBando production-readiness trace

**Date:** 2026-12-06  
**Repository:** `malocollective5core18-hue/pure_hotbando`  
**Branch:** `codex/core-integrity-repair-20261204`  
**Starting revision:** `b93e87a109da2f33fe922fbfddf2ffac1917ce6c`

## Customer-visible report

The operator generated a one-time bootstrap for router serial `D5AD00D733CD/108/13`. The provided RouterOS text was the generated script itself; it did not include the router's execution result. Render logs at 2026-12-06 11:10 UTC show the admin session-creation request and subsequent session-list requests. They do **not** show `POST /api/zero-touch/register` or any router polling request.

### Earliest confirmed boundary

The request flow stops before the server's public registration route. The server created/listed the owner's provisioning session; the supplied evidence does not show the router executing the script far enough to submit the one-time secret. Therefore the first failing RouterOS command is **UNRESOLVED** from these artifacts. The script's preflight gates are RouterOS 7.19+, SHA-512 capability, DNS resolution, and physical RouterBOARD serial availability. The next decisive evidence is the output printed by the generated script: `RouterOS detected: ...` and `Enrollment stopped safely: ...`.

## Traced workflow and gates

1. `frontend/src/views/admin/Routers.vue` requests a serial-bound enrollment session.
2. `routes/routerProvisioningAdmin.js` returns the one-time secret and generated script; `services/routerProvisioningSessions.js` stores only its hash and expiry.
3. `utils/routerProvision.js::generateBootstrapScript` runs RouterOS preflight, then sends HTTPS POST `/api/zero-touch/register`.
4. `routes/zeroTouch.js::handleRegister` validates HTTPS and physical/approved serial identity, consumes the session through `registerRouter`, and returns a signed wait script.
5. The router stays pending. An admin must choose **Connect** before the router receives full configuration. `provisionRouter` then applies configuration; a heartbeat and fresh WireGuard handshake are required for configured/online status.

This workflow does not factory-reset the router. A full reset would remove WAN, firewall, user, and operator-managed configuration and may remove the router's internet path. No reset was introduced. The provisioning scripts are designed to manage HotBando-owned settings while preserving unrelated resources.

## Confirmed changes in this follow-up

| Finding | Change | Evidence/status |
| --- | --- | --- |
| Enrollment script ran commands line by line, losing RouterOS local-variable scope; cleanup used invalid `:set var` syntax. | Wrap bootstrap in one `:onerror` block, capture fetch errors, print detected RouterOS version, use valid empty-string cleanup, and show a stop message instead of reporting success after a failed preflight. UI now says paste the complete block at once or import the `.rsc`. | Generator regression tests pass. RouterOS runtime remains **UNVERIFIED**. |
| Zero-touch server errors lacked a stable error ID and request correlation in the response/log entry. | Registration/provision errors now log `errorId`, `requestId`, operation, PostgreSQL fields, and stack; API responses include safe message, `error_id`, `error_code`, and `request_id`. Serial/session rejection paths are also correlated. | Route regression tests pass. No router request was present in the supplied Render window to validate live correlation. |
| Locations query failed PostgreSQL grouping (`42803`) and joined aggregates could multiply counts. | Location and router/user stats are aggregated separately in `models/Location.js`. | Structural regression tests pass; live Supabase query not run. This fix was committed in `b93e87a`. |

The one-time enrollment secret was pasted into the conversation artifacts. Revoke that session and discard its script; generate a fresh session only when ready to attempt enrollment. Never paste the replacement secret into logs or chat.

## Verification

- Full Jest suite: **41 suites passed; 302 tests passed; 3 skipped**.
- Focused zero-touch, RouterOS generator, and location query suite: **3 suites passed; 34 tests passed**.
- `node --check` on changed JavaScript and `git diff --check`: passed.
- Frontend Vite production build: passed on the preceding source commit `b93e87a` (the follow-up changes do not modify frontend source).
- Tests use mocked database/router boundaries where noted. They do not establish live PostgreSQL behavior or router behavior.

## Readiness decision

**General customer production readiness: NOT VERIFIED / NOT READY TO CLAIM.** Source-level regressions pass, but this review has no live Supabase transaction/query evidence, no confirmed Render deployment SHA for the latest commit, no RouterOS 7.19 execution output, no registration request from the physical router, and no verified WireGuard handshake or customer internet session. A healthy web service and passing Jest suite do not prove customer connectivity.

The next test must use a dedicated test router and a fresh, short-lived enrollment session. Capture the RouterOS detected-version/error output and the matching Render request/error ID. After automatic peer apply, confirm configuration delivery, heartbeat, WireGuard handshake, and a real test-client session before calling the router customer-ready.
