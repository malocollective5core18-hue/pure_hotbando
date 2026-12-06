# Controlled physical-router enrollment verification

**Status: NOT RUN.** This is a checklist for a separately authorized staging test with an RB2011UiAS-2HnD running RouterOS 7.19. No physical router was configured during this code change.

## Safety prerequisites

- Use a staging deployment and a non-customer router. Confirm a restorable backup exists and the technician can recover the router locally.
- Apply the additive PostgreSQL migration before opening the enrollment UI. Configure `ENCRYPTION_KEY`, the public HTTPS base URL, and the separate WireGuard UDP endpoint.
- Verify the intended WAN path is already active. HotBando must not set WAN addressing or routes.
- Use the Router Management → Site Setup page to generate the session for the physical serial. Do not paste credentials into terminal command history, URL query strings, screenshots, logs, or this report.
- Keep the current router management path available. Do not test on a customer network.

## Enrollment and approval sequence

1. Generate a session while authenticated as an admin. Confirm the UI displays a 15-minute expiry and that a second generation revokes the earlier issued session.
2. Confirm the bootstrap has HTTPS URLs with `check-certificate=yes`, contains the one-time credential only in the POST body, and targets the entered physical serial.
3. Paste it into the test router terminal. Record only redacted result/status and elapsed time; do not capture script contents or credentials.
4. Confirm the router appears as PENDING and has not received the full production configuration. Check that a heartbeat or interface presence alone does not mark it online.
5. Attempt replay with the consumed secret and confirm it is rejected. Attempt an incorrect serial and confirm rejection. Confirm revoked and expired sessions are rejected.
6. In the owner dashboard, review the physical serial and explicitly choose Connect. Confirm the router remains configuring until a server-observed fresh WireGuard handshake and authenticated completion heartbeat.
7. Verify that the WireGuard peer public key and assigned address match the intended database record. Do not expose its private or preshared key in evidence.
8. Confirm an authenticated heartbeat reports the expected router identity and that server status records the handshake timestamp. A successful API response alone is not proof of client DHCP, RADIUS, DNS, or internet access.
9. Verify captive portal, DHCP, RADIUS authentication/accounting, and internet access separately with a controlled test client. Record outcomes without storing user secrets or payment data.
10. Re-run the approved configuration poll and bootstrap workflow to check idempotence, resource ownership, retry cleanup, and absence of duplicate schedulers/interfaces. Test an intentionally failed fetch and an import failure only on the recoverable staging device.
11. Exercise credential rotation by installing the one-hour rotation script on the test router. Confirm the new heartbeat and polling credentials work, the old credentials fail after promotion, and the owner can revoke the router credential row.

## Evidence to record

Record router model, exact RouterOS version, test environment, migration version, timestamps, HTTP status codes, session state transitions, observed WireGuard handshake age, and pass/fail for each step. Redact serial numbers when sharing publicly. Never include one-time secrets, router tokens, configuration MAC keys, RADIUS secrets, WireGuard private keys, or full bootstrap scripts.

## Stop conditions

Stop without importing configuration if RouterOS version parsing, DNS, certificate validation, SHA-512 integrity verification, serial matching, WAN/default-route readiness, or ownership preflight fails. Do not bypass certificate or integrity checks. Do not approve a router if its physical serial is not the intended serial.

This checklist is not evidence of a completed staging or hardware test. Update its status only after the steps are actually run and attach redacted evidence.
