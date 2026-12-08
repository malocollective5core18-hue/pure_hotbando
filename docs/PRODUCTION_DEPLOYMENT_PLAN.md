# Production Deployment Plan

**Current decision: DO NOT DEPLOY YET.** Source tests pass, but the database migration and frontend build are pending, and the router's captive portal objects are absent in the supplied live snapshot.

## Pre-deploy gates

1. Review the code diff and preserve unrelated working-tree changes.
2. Install frontend dependencies from the existing lockfile in a controlled build environment and run `npm run build`.
3. Apply `supabase/migrations/20261208100000_router_poll_evidence.sql` to the intended Supabase project using its migration process. Confirm `public.mikrotiks.last_poll_at` exists before deploying the code that queries it.
4. Verify the Render service's configured repository and deploy branch from the Render dashboard; this repository contains no Render service manifest and the current deployed SHA was not available.
5. Confirm required runtime variables are present without printing values. For direct RouterOS telemetry, configure `MIKROTIK_API_PASSWORD` before a new router is registered so generated config creates the dedicated `hotbando-api` account and the database row stores the same credential. Existing routers need an explicitly managed credential update; this audit did not alter them.
6. Verify host-agent URL and HMAC configuration without disclosing either secret; confirm server public key matches the live host identity.
7. Check Render health and logs, database, host-agent, and selected router after the correct branch/commit is deployed.

## Controlled release sequence

1. Push only `codex/production-mikrotik-integrity-recovery` after review; confirm whether Render auto-deploys that branch before pushing.
2. Apply the additive migration before application rollout. Do not restore over or rewrite production data.
3. Deploy the intended commit only after Render branch/deploy behavior is confirmed.
4. Verify startup and `/health`, then confirm actual deployed SHA from Render release details.
5. Observe one isolated router: authenticated poll timestamp, heartbeat timestamp, host handshake, and derived status must agree.
6. Use a test SSID/client to verify DHCP/DNS/HotSpot redirect, invalid/valid login, session accounting, and actual internet access.
7. Do not call the production system ready until all acceptance criteria are evidenced.

## Roll-forward evidence to capture

- Git SHA from Render release.
- Supabase migration history/schema check.
- `/health` response and database status.
- Host-agent health and live WG identity/handshake state (no secrets).
- Router ID, authenticated poll, heartbeat, setup verification, handshake timestamps.
- Read-only RouterOS HotSpot, DHCP, DNS, firewall/NAT, and installed-file verification.
- Isolated client redirect and access results.
