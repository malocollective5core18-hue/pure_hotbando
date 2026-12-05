# HotBando prototype integration and quick-setup repair

**Repository:** `roberttaliguli-byte/hotbando`  
**Target:** `master_02`  
**Repair source:** `codex/core-integrity-repair-20261204`  
**Original target:** `1aefdeb5625e3f1b03a17fdf2c3289bb884ea2fc`  
**Source repair commit:** `fb1cd1ecc83c8a8d1638b1c717bc69a2cea38e80`  
**Integration merge:** `4f08c2f8c19d927ffd50aedf8eca9ca88f2ee7d1`

## Quick-setup root-cause map

Before this repair, `routes/mikrotikSetup.js` treated the interface name `wg-hotbando` as proof of ownership and attempted to remove that interface. Read and delete errors were swallowed. The required RouterOS interface, peer, address, route, and firewall operations also caught errors, logged warnings, and continued. The route wrote `setup_status='configured'` before publishing/applying the server peer. Server peer, apply, and ping failures were warnings, while the SSE `done` event still returned `success: true` even when `tunnelVerified` was false.

The repaired route delegates the device work to `utils/quickSetupWireguard.js`:

- Existing resources are updated only when their exact `HotBando:quick-wg:*` ownership comment is present. An unmarked interface can be adopted only when its RouterOS public key matches the persisted router key and its expected name and listen port match. Any operator comment, conflict, duplicate, or unverifiable ownership fails without deletion or modification.
- Required interface, peer, address, route, and firewall operations are checked by reading the resource back from RouterOS. Exceptions stop dependent operations and propagate to the SSE error response.
- WireGuard key/IP identity is persisted before RouterOS changes and reused on retry. Partial state is not regenerated. No destructive rollback is attempted.
- Server peer publication and apply results are checked. Setup then requires a running server status and a fresh handshake for the router public key before the final database update records `configured` and `online`.
- Any required-stage or final persistence failure leaves setup failed/incomplete and the endpoint emits `success: false`; the admin UI displays the error message.
- The former API-service allow-list update is intentionally deferred because overwriting that operator-managed access list can lock out management before the tunnel is proven. It is optional to establishing the tunnel.

## Integrity findings

| Area | Status | Evidence / limit |
|---|---|---|
| MySQL 8.0 migrations | **FIXED** | MySQL 8.0.46 migration integration executed the full migration set, repeated guarded RADIUS migrations, and upgraded a legacy schema. |
| RADIUS identity and false success | **FIXED** | Real Perl/DBI integration verifies missing identity and persistence errors are not acknowledged as success. |
| RouterOS ownership and retries | **PARTIALLY FIXED** | Quick setup and `routerManager.configureRouter` have stateful fake-router regression coverage. Real RouterOS command behavior remains **UNVERIFIED**. |
| Quick-setup identity and completion | **FIXED in source** | Stable serial registration is preserved; completion is gated on all required steps and a fresh host-observed handshake. Physical device readback remains **UNVERIFIED**. |
| WAN preflight | **PARTIALLY FIXED** | Quick setup checks an enabled active default route before registration or mutation. This does not prove internet reachability; real WAN behavior remains **UNVERIFIED**. |
| RADIUS session generations | **FIXED** | Real MySQL/DBI coverage includes duplicate, stale, ambiguous, and reused session events. |

## Validation evidence

| Check | Result |
|---|---|
| Focused quick-setup regressions | **PASS:** 22 tests covering endpoint SSE behavior, ownership, repeated provisioning, required RouterOS/server failures, handshake failures, and database failures. |
| Full Jest suite on merged `master_02` | **PASS:** 261 passed, 3 skipped; 264 total across 35 suites. |
| MySQL 8.0.46 migrations and real Perl/DBI accounting | **PASS on the core repair source tree:** disposable MySQL integration passed both migration/legacy-upgrade and accounting packet tests. The final quick-setup-only ownership adjustment changed no SQL, migrations, or Perl code; the DB integration was not rerun after that adjustment. |
| Frontend production build | **PASS:** Vite production build completed. |
| Perl syntax | **PASS:** `hotbando_auth.pl` and `HotBandoAccounting.pm`. |
| JavaScript syntax | **PASS:** changed route, helper, wireguard service, and new tests. |
| `git diff --check` | **PASS** |
| Fake RouterOS tests | **PASS**, but are not evidence of physical RouterOS behavior. |
| Physical MikroTik, real tunnel/WAN, FreeRADIUS service, and customer connectivity | **UNVERIFIED**; these are the purpose of the prototype test deployment and still need controlled testing. |

## Deployment status and limits

The project uses Docker Compose on a VPS; its deployment guide previously named a different GitHub repository and did not identify a production host. The operator has confirmed the host is a DigitalOcean Droplet. This session has no `doctl` executable, Droplet address, or SSH host alias, so I could not inspect or update the Droplet. A read-only `GET https://hotbandowifi.online/health` returned HTTP 200 with database and Redis connected, but that endpoint does not identify a commit. The live homepage referenced `assets/index-BvLvS_KM.js`, while the `master_02` production build references `assets/index-CQiT-Jkx.js`; therefore the deployed frontend artifact was not confirmed as this build. Do not treat the GitHub push or generic health response as deployment proof. To deploy and verify, connect to the authorized Droplet, pull `master_02`, apply required migrations, rebuild/restart the app and FreeRADIUS containers, then confirm the served commit and health before device tests.

Use a dedicated test router and test customer account. The automated RouterOS tests use a stateful fake and do not establish behavior on a physical router. Do not run destructive tests on customer equipment.
