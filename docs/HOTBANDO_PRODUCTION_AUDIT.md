# HotBando Production Readiness Audit

**Date:** 8 December 2026
**Repository:** `malocollective5core18-hue/pure_hotbando`
**Working branch:** `codex/production-mikrotik-integrity-recovery`
**Base commit:** `c8d8085ebcf8bf999622fd377d24a8c45545f93b`
**Disposition:** **DEVELOPMENT FIXED — PRODUCTION NOT VERIFIED**

## Scope and safety

Source, tests, schemas, generated RouterOS script logic, and the user-provided router evidence were reviewed. No Render settings, Supabase production records, MikroTik configuration, WireGuard peers, host services, customer sessions, or credentials were changed. Existing local edits in `docs/SUPABASE_SETUP.md`, `frontend/src/views/admin/Routers.vue`, and the untracked `scripts/create-superuser.js` were preserved; the Vue file also contains this mission's targeted UI repair.

The implementation baseline is the specified remote branch's `c8d8085` commit, confirmed by the local checkout and the previous read-only remote-ref check. This working branch is based on that commit. It is not pushed or deployed.

## Confirmed root causes

1. **Dashboard status used the wrong liveness evidence.** `getAllRoutersStatus()` selected `last_seen` and returned it as `lastHeartbeatAt`. `connectRouter()` writes `last_seen` during approval before any router heartbeat, so provisioning activity could be displayed as a heartbeat. It also called `getRouterHealth()`, which only read the database and fabricated CPU, memory, session counts, and API reachability from stored `status`.
2. **API reachability was not independently tested.** Stored `status='online'` was treated as current RouterOS API reachability. A database status is not proof that the management API answered.
3. **A stale OFFLINE database flag blocked recovery probes.** `getRouterConnection()` refused to connect when the stored status was offline, preventing the API from proving that the router had recovered.
4. **Management authentication tried guessed credentials.** The API client tried stored, literal `admin`, a configured/default password, and empty-password variants, then could persist the password that happened to work. This hid credential drift and included a hardcoded fallback. It now uses only the stored credential and returns an actionable error if none is configured.
5. **Polling evidence was not persisted separately.** The application could not show the last authenticated router poll independently from heartbeat and provisioning timestamps.
6. **The reported router had no active HotSpot interception objects.** The user-provided terminal checks reported zero enabled `hotbando-server`, zero HotBando gateway address, zero enabled HotBando DHCP server, zero bridge ports on `bridge-hotbando`, and zero `hotspot/login.html`. Those facts explain why that captured router state could let Wi-Fi clients bypass the HotSpot redirect. They do not establish why the full configuration failed to install; its execution/import stage is unknown without router logs and current state.

## Status model now implemented

The fleet endpoint derives state from evidence instead of trusting the `status` column:

- `registered`: owner approval is pending.
- `awaiting_connection`: provisioning is in progress and no recent authenticated heartbeat exists.
- `verifying`: provisioning is in progress and a recent heartbeat exists.
- `online`: configured, heartbeat within five minutes, and host-observed WireGuard handshake within 180 seconds.
- `degraded`: only one of the heartbeat and handshake signals is fresh.
- `offline`: evidence has been observed but all available liveness signals are stale.
- `failed`: setup explicitly failed / database error lifecycle state.
- `unknown`: there is not enough runtime evidence to decide.

The fleet list does not claim RouterOS API reachability or show live zero metrics. It returns `apiReachable: null` until a direct management request is made. Opening router details makes that request; incomplete or failed RouterOS telemetry returns an error/503 and is shown as unavailable. Heartbeat, poll, successful setup verification, and last handshake remain separate fields.

## Architecture and customer traffic

See [HOTBANDO_ARCHITECTURE.md](./HOTBANDO_ARCHITECTURE.md).

## MikroTik Environment Baseline — 8 December 2026

### Confirmed terminal evidence supplied by the operator

- RB2011UiAS-2HnD, mipsbe, RouterOS 7.19 Stable; MIPS 74Kc, 600 MHz, one core; 128 MiB RAM and storage, approximately 73.5 MiB RAM / 106.2 MiB storage free, 0% bad blocks, 3–4% CPU.
- Timezone `Africa/Dar_es_Salaam`, GMT+03:00.
- NTP client enabled and synchronized to `time.google.com`; `time.cloudflare.com`, `time.google.com`, and `pool.ntp.org` are configured. The duplicate-address response was for an already-present NTP server. The invalid `primary-ntp` / `secondary-ntp` commands are not used by source scripts.
- RouterOS `fetch` retrieved the HTTPS application homepage with certificate validation enabled.
- Separate terminal output reported one `hotbando-poll` and one `hotbando-heartbeat` scheduler, but zero HotSpot server, gateway, DHCP server, bridge port, and `hotspot/login.html` objects.

These are operator-provided outputs, not a fresh independent host connection. Homepage TLS only proves that one HTTPS fetch succeeded. It does not prove authenticated API polling, provisioning import, WireGuard, portal interception, user login, or internet access.

### Code-level compatibility tests

Passed tests assert RouterOS 7 enrollment gating, trust-anchor command ordering, Tanzania timezone command, conditional NTP additions, wait for NTP synchronization, HTTPS certificate verification, scheduler ownership/idempotency, portal redirect generation, and managed-resource safety. These are source/generator tests; no RouterOS parser, RB2011 emulator, or live hardware script import was available.

### Render deployment evidence

- A prior read-only `/health` probe returned HTTP 200 with PostgreSQL connected and Redis unavailable; it did not reveal the running Git SHA.
- During this turn, direct DNS lookup of `pure-hotbando.onrender.com` failed in the execution environment, and the browser viewer could not access the URL. Current Render status and deployed SHA are therefore **NOT VERIFIED**.
- No `render.yaml` or repository deployment workflow specifying the Render branch was found. Render dashboard settings were unavailable.

### Actual live-router verification

**NOT VERIFIED.** No current authenticated RouterOS API session, live WireGuard handshake read, `/ip hotspot` state, DHCP lease, DNS interception, firewall/NAT chain, installed file contents, scheduler source, unauthenticated client, or customer session was inspected during this turn.

### Outstanding tests

- Apply the additive Supabase migration before deploying code that selects/updates `last_poll_at`.
- Install frontend dependencies and run the Vite build.
- Verify the exact Render deployed commit and environment settings without exposing secret values.
- On an isolated RouterOS 7.19 RB2011 test window, inspect the complete import outcome and independently verify HotSpot, DHCP, DNS, firewall/NAT, portal files, API heartbeat, WireGuard handshake, valid/invalid login, and authorized internet access.
- Check current WAN/default-route and radio/bridge topology before applying any generated configuration. Do not run the provisioning script as part of this audit.

## Changes implemented in this branch

- `utils/routerLifecycle.js`: requires independent fresh heartbeat and handshake evidence for ONLINE; stale database status alone cannot establish liveness; exposes UNKNOWN.
- `controllers/adminController.js`: fleet status uses `last_heartbeat_at`, poll and verification timestamps, host runtime handshakes, and unknown metrics; live status endpoints now report failure instead of synthetic success.
- `utils/mikrotik.js`: offline status no longer prevents a live probe; API connection success/failure no longer fabricates or overwrites heartbeat/status; only the saved credential is attempted; incomplete RouterOS telemetry is a failure, not zeroes.
- `utils/wireguard.js`: exposes whether live host handshake data is available.
- `routes/zeroTouch.js`: records `last_poll_at` only for authenticated poll/status handling.
- PostgreSQL schema and Supabase migration add `last_poll_at`.
- `frontend/src/views/admin/Routers.vue`: displays degraded/unknown states, keeps unavailable metrics blank, and fetches verified RouterOS information when details are opened.
- Regression tests cover strict status evidence, direct API response behavior, and no credential guessing.

## Acceptance summary

| Area | Result |
|---|---|
| Git branch/base | PASS locally; not pushed |
| Render deployed commit | NOT VERIFIED |
| MikroTik management connectivity | NOT VERIFIED |
| WireGuard peer/handshake | NOT VERIFIED during this run |
| Authenticated polling | Code tests PASS; production poll NOT VERIFIED |
| Router status agreement | Source/tests PASS; production state NOT VERIFIED |
| Router information | Live detail collection repaired; production data NOT VERIFIED |
| HotSpot server/profile | NOT VERIFIED; supplied snapshot reports server absent |
| DHCP | NOT VERIFIED; supplied snapshot reports service absent |
| DNS interception | NOT VERIFIED |
| Firewall/NAT | NOT VERIFIED |
| Captive portal redirect | NOT VERIFIED; supplied snapshot reports login file absent |
| Customer authentication | Backend tests PASS; live valid/invalid login NOT VERIFIED |
| Authorized internet access | NOT VERIFIED |
| Installed RouterOS scripts/files | PARTIAL names reported; contents/integrity NOT VERIFIED |
| Script integrity | Generator tests PASS; no live source/checksum comparison |
| Scheduler jobs | PARTIAL: two names reported once; source/enabled/last-run NOT VERIFIED |
| Retry/idempotency | Source tests PASS; repeated physical RouterOS run NOT VERIFIED |
| Database/router state | Source consistency repaired; production migration pending |
| Dashboard | Source/test repair PASS; deployed rendering NOT VERIFIED |
| Recovery | Plan documented; no production recovery executed |
| Hardware: RB2011UiAS-2HnD | Operator evidence CONFIRMED; script execution on hardware NOT VERIFIED |
| RouterOS: 7.19 Stable | Operator evidence CONFIRMED; only generated-code compatibility tests PASS |
| Timezone: Africa/Dar_es_Salaam | Operator evidence CONFIRMED |
| NTP synchronization | Operator evidence CONFIRMED |
| NTP idempotency | Source/generator tests PASS; no additional NTP command executed |
| HTTPS certificate verification | Homepage fetch evidence CONFIRMED; authenticated API communication NOT VERIFIED |
| Actual authenticated HotBando API | NOT VERIFIED |
| Frontend build | BLOCKED; Vite missing in frontend node_modules |

**Final classification: DEVELOPMENT FIXED — PRODUCTION NOT VERIFIED.**
