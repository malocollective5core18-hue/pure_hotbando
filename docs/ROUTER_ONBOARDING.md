# Router provisioning and enrollment

Pure HotBando uses an owner-approved, two-stage MikroTik enrollment flow. Router registration does not approve a router, and approval does not mark it online. The backend marks it operational only after an authenticated completion heartbeat and a fresh WireGuard handshake for that router's key.

## Before enrollment

- Apply `supabase/migrations/20261206100000_router_provisioning_credentials.sql` to an existing database. Fresh databases receive the same tables from `supabase/migrations/20261205000000_initial_schema.sql`.
- Configure `ENCRYPTION_KEY` so router-scoped heartbeat, poll, management, and configuration-integrity credentials can be encrypted at rest.
- Set the public HTTPS URL used by routers (`PUBLIC_BASE_URL`) and configure the separate UDP-capable WireGuard server endpoint (`SERVER_PUBLIC_HOST` / `SERVER_PUBLIC_IP`). The web-service hostname is not a WireGuard UDP endpoint.
- The router must already have working WAN/default routing and DNS, plus outbound NTP access (UDP/123) to `time.cloudflare.com` or `time.google.com` and outbound HTTPS. The generated scripts do not invent WAN configuration.

## Enroll a router

1. Sign in with an `admin` or `super_admin` account and open **Routers → Site Setup**.
2. Enter the physical RouterBOARD serial printed on the intended device and choose **Generate one-time secret**.
3. Copy the secret or the generated bootstrap script immediately. The secret is shown once in the page's memory, expires after 15 minutes, and is not returned by the session-list endpoint. Generating another session for that serial revokes the earlier issued session.
4. Connect the intended router to the internet. In WebFig/WinBox Terminal on that physical router, run the preparation script. It requires RouterOS 7.19 or newer; enables built-in certificate anchors; sets the timezone to `Africa/Dar_es_Salaam`; adds the two NTP servers only if absent; enables NTP; and waits up to 180 seconds for synchronization. It sends no HTTPS request if time does not synchronize. This step changes router clock/trust/NTP settings, but does not create a router record or apply HotBando hotspot/VPN configuration.
5. After the admin page confirms preparation, request and run the separate registration script. It rechecks the physical serial, uses HTTPS with certificate verification, posts the one-time credential in the request body, and imports only the pending polling script after the registration marker is verified.
6. Confirm the router appears under **Waiting for your Connect**. Review its serial and explicitly press **Connect**. Registration alone leaves it pending.
7. After approval, the router polls for its configuration. The server does not serve a full configuration to pending routers. The router reports completion with its scoped heartbeat credential; the server verifies a fresh WireGuard handshake before setting `configured`/online.

If the secret expires, is consumed, or is revoked, generate a new session. A device that completed registration but lost its response may already have router-scoped credentials; use the router detail page's **Rotate router credentials** workflow when available rather than reusing the consumed enrollment secret.

## Credential handling

- Enrollment secrets are 32 random bytes and the database stores only SHA-256 hashes. Session consumption is an atomic PostgreSQL update inside the same transaction as router registration and credential creation.
- Each router receives separate random heartbeat, polling, management, and configuration-integrity credentials. Token hashes are used for authentication; recoverable copies and the configuration key are encrypted with `ENCRYPTION_KEY` because RouterOS scripts need to receive them.
- Device credentials are sent by HTTPS POST body, never query strings. Authenticated admin secret responses use `Cache-Control: no-store` and are not logged.
- Rotation installs pending per-router credentials and promotes the new set on its first authenticated use. The generated rotation script must be run on the intended router before its one-hour expiry.

## Operations and diagnostics

- `POST /api/admin/router-provisioning/sessions` (admin session + CSRF): create a session and return its one-time secret/bootstrap. The route is rate limited.
- `GET /api/admin/router-provisioning/sessions` (admin session): list session metadata only.
- `POST /api/admin/router-provisioning/sessions/:sessionId/revoke` (admin session + CSRF): revoke an unused session.
- `POST /api/admin/router-provisioning/routers/:routerId/rotate` (admin session + CSRF): prepare per-router credential rotation and return its script once.
- `POST /api/zero-touch/register`: one-time enrollment. `GET` is rejected.
- `POST /api/zero-touch/provision` and `POST /api/zero-touch/heartbeat`: scoped router credentials in POST bodies. Legacy query/GET credential flows are rejected.
- The former `GET /api/admin/mikrotik-setup/bootstrap` endpoint returns `410`; it cannot safely create a reusable bootstrap.

## Verification boundary

Jest tests exercise the actual Node script generators, API handlers, session hashing and mocked concurrent-consumption behavior. These tests do not execute RouterOS code or prove database locking against a real Supabase PostgreSQL instance. A SHA-512 keyed manifest check is embedded in the RouterOS bootstrap/config poller, but exact RouterOS 7.19 parser, SHA-512 transform behavior, certificate trust on the RB2011, storage limits, and idempotent imports require a controlled RB2011UiAS-2HnD running 7.19. Do not claim those hardware or staging gates from local tests alone.

Do not put real router secrets, bootstrap scripts, or customer credentials into Git, support tickets, or logs.
