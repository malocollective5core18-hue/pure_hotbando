# Router preflight and CA trust repair

## What the flow does

The admin Site Setup script performs readiness checks on the MikroTik before it
contacts HotBando or imports any setup script. It checks the physical serial,
identity, model, RouterOS version, uptime, free-space availability, clock text,
active default route, DNS lookup, external IP reachability, built-in CA trust,
and a certificate-verified request to the backend `/health` endpoint. A failed
required check stops the script and prints its diagnostic ID and failed check.

The same read-only checks run before the wait script installs its poll and
heartbeat schedulers, and before the full provisioning script changes router
configuration. The script does not treat HTTP reachability, registration,
heartbeat, and a WireGuard handshake as the same status.

## Repair policy

Site Setup defaults to **read-only diagnostics**. An administrator can select
**Authorize built-in CA trust repair for this script** before loading it. In
that mode the generated script reads the RouterOS version and trust property,
sets only `/certificate/settings/set builtin-trust-anchors=trusted`, reads the
property again, and proceeds only if it reports `trusted`. It never disables
certificate checks or installs downloaded roots. DNS, clock, WAN, storage, and
backend failures are reported for an operator to fix.

The authorization applies only to the generated script the administrator
copies. It is not a permanent server-side policy and is not saved in the
database. Do not select it unless you authorize this specific router's CA trust
setting to change.

## Example terminal output

Successful checks end with:

```text
PASS: RouterOS 7.x
PASS: active default route exists
PASS: DNS resolved pure-hotbando.onrender.com to <router-resolved-address>
PASS: external IP connectivity
PASS: built-in CA trust is enabled
PASS: HTTPS certificate verification and backend health request
HOTBANDO PREFLIGHT: PASS
```

A failed check ends with:

```text
FAILED: built-in CA trust is not enabled
FAILED: HTTPS certificate verification or backend health request failed
HOTBANDO PREFLIGHT: FAILED
Failed check: verified HTTPS health request failed
HOTBANDO PREFLIGHT FAILED (HB-PF-<generated-id>)
```

These are examples, not observed device results. Each generated script has its
own diagnostic ID. Reports are posted to HotBando only after the router has
passed its certificate-verified health request, then appear under Site Setup
in the admin dashboard. If DNS/TLS/backend access itself fails, the diagnostic
ID and failed check remain in the router terminal because the router cannot
securely reach the report endpoint.

## Deployment and rollback

Apply `database/migrations/20261206_add_router_preflight_reports.sql` before
deploying so the report API and dashboard can store/read results. For a fresh
database, `database/schema.sql` also includes the table. Keep `PUBLIC_BASE_URL`
or `APP_URL` set to the public HTTPS base URL in Render. The generated script
will refuse a non-HTTPS URL. Deploy the tested feature branch through the
normal Render branch selection after review. To roll back, redeploy the
previous Render commit; the script performs no automatic cleanup or reset.

## Verification limits

Automated tests validate generated script contents and ordering. They do not
run RouterOS or prove the script parses on hardware. RouterOS command parsing,
CA trust repair, DNS, clock accuracy, free-space thresholds, and actual
certificate validation still need a physical or CHR RouterOS 7.x run before
calling the change hardware-verified. A valid HTTPS health response proves
only the backend request; it does not prove router registration, heartbeat,
WireGuard peer setup, handshake, or customer internet service.

Reports are authenticated with the existing router registration secret and
bounded before storage. They are diagnostic evidence from the generated
RouterOS script, not cryptographic attestation. Owner approval and LAN quick
setup still have server-side entry points that cannot run RouterOS HTTPS checks
when a router is offline. This change does not claim those paths enforce a
fresh preflight report as a gate. Full enforcement needs a challenge-bound
fresh result and a recheck protocol.
