# Production Rollback Plan

No rollback has been executed.

## Application rollback

1. Record the current Render release SHA and deployment logs.
2. If the release fails, redeploy the previously verified Render commit using the Render dashboard. Do not assume a Git push or branch change is the rollback.
3. Keep the additive `last_poll_at` column during application rollback; older application code ignores it. Do not drop the column during incident response.
4. Confirm `/health`, database connectivity, router heartbeat handling, and host-agent communication after rollback.

## Supabase migration rollback

The migration only adds nullable `mikrotiks.last_poll_at`. It has no data rewrite. Ordinarily leave it in place for safe forward recovery. If a reviewed rollback specifically requires removing it, first restore an application version that no longer references it and confirm no dependent process uses it; then run `ALTER TABLE public.mikrotiks DROP COLUMN last_poll_at;` through the controlled Supabase migration process. This action has not been run.

## MikroTik rollback

No router configuration was changed. If a later approved provisioning attempt fails, preserve full router exports and current object listings first. Do not run broad cleanup, remove unfamiliar files, flush firewall/NAT, reset the router, or remove WireGuard peers. Restore only verified HotBando-owned objects from a known backup with an operator-approved maintenance window; preserve the currently working timezone, NTP servers, WAN, customer configuration, and unrelated peer state.

## Host-agent / WireGuard rollback

No host files, services, WireGuard config, peers, or NetworkManager profiles were modified. Any later host rollback must use the recorded pre-change backup and verify the existing interface and MikroTik handshake before and after; never restart or replace the interface as a routine application rollback.
