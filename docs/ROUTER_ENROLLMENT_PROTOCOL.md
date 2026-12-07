# MikroTik enrollment v3 protocol

## Transport and integrity

All router-to-server enrollment and provisioning requests use HTTPS with RouterOS `check-certificate=yes`. The first preparation script is an initialization step: it enables built-in trusted certificate anchors, fixes the timezone to `Africa/Dar_es_Salaam`, idempotently adds Cloudflare and Google NTP servers, enables NTP, and waits up to 180 seconds for the RouterOS NTP status to become `synchronized` with a real server. It stops before HTTPS when clock initialization fails or the clock remains at the factory-reset epoch. The authenticated mechanism is standard TLS server certificate validation and TLS record integrity, not an application-level hash or MAC. A fetch/TLS failure stops the current independent script before it imports or applies a response. The hostname must match the production certificate and the router clock must be synchronized.

For approved configuration delivery, the poll scheduler first POSTs to `/api/zero-touch/provision/status` and reads a tiny ASCII state marker. Only `HOTBANDO-PROVISION-READY-V1` triggers a second certificate-verified POST to `/api/zero-touch/provision`; the complete script is imported from its file without copying the whole config into a RouterOS string.

The previous `HotBando-Provisioning-v1` value was a custom SHA-512 secret-prefix construction. It was not HMAC. RouterOS scripting documentation lists `sha512` but does not list HMAC as a supported `:convert` transform, so the system no longer pretends that construction is a standard MAC. No enrollment or provisioning response is accepted over plain HTTP.

Responses have an ASCII-only first-line protocol marker and LF newline:

- Preparation: `# HOTBANDO-PREPARATION-VERIFIED-V1\n`
- Preparation rejection: `# HOTBANDO-ERROR-V1\n` followed by `error_id`, `error_code`, `request_id`, and a safe message. The HTTP exchange completes with status 200 so RouterOS 7.19 can read the protocol body; the script advances only when the success marker is the exact first line.
- Successful registration followed by the pending-only RouterOS script: `# HOTBANDO-REGISTRATION-VERIFIED-V1\n`
- Approved full configuration: `# HOTBANDO-PROVISION-V1\n`
- Not yet approved: `# HOTBANDO-PENDING-V1\n`

Scripts require the expected success marker at byte/string position zero before advancing or importing a response. A preparation error marker is printed with its trace identifiers and stops the script. Its HTTP 200 status means the protocol response was delivered; it does not mean preparation succeeded. The marker is a state discriminator, not a cryptographic signature; authenticity and byte integrity come from TLS certificate validation. `text/plain; charset=utf-8` is used for generated RouterOS source and ASCII markers. Scripts do not parse or reserialize a signed payload, so there is no digest boundary or canonicalization ambiguity.

## Independent steps and transitions

1. Session creation stores hashes of the registration secret and preparation token. Both raw values are encrypted at rest. The UI initially receives only the short preparation script.
2. The preparation script changes certificate trust, timezone, and NTP settings, then waits for synchronized time before it reads physical serial, identity, model, and RouterOS version and POSTs those values and the preparation token to `/api/zero-touch/prepare`. It does not remove existing NTP servers and only adds either configured server when that exact address is absent. The server verifies owner, expiry, token, serial, and RouterOS 7.19+ before recording preparation. No router record is created by this step. A bounded NTP timeout or invalid clock stops before the HTTPS request and reports an initialization-specific error.
3. The owner UI requests the registration script only after reading the server's `preparation_verified_at`. The script reads serial again, submits the session ID and one-time secret in a POST body, and checks the registration marker before importing the returned pending-only poll/heartbeat script. The secret is never placed in the URL, printed, or logged.
4. Registration consumes the exact session ID and credential atomically in the same database transaction as router/credential creation. The transaction records the router ID and `registration_received_at`. A retry cannot consume the same session again. A lost response can be recovered by the owner as a pending-only script after the backend independently verifies the router record and pending state.
5. The verification endpoint reports registration verified only if the session is consumed, the router exists, the normalized serial matches, and `setup_status` is `pending`. The owner must explicitly approve it before the router receives full configuration. Operational status is reported separately from registration and uses router API or live WireGuard handshake evidence. Last heartbeat has its own timestamp and is not inferred from registration time.

Every script is independently executable and declares its own locals. No step relies on variables from another script, and UI buttons that say “Mark as Executed” only trigger a status refresh; they do not advance backend state. The next step is unlocked by server state.

## Deployment

RouterOS implementation references: [MikroTik scripting](https://help.mikrotik.com/docs/spaces/ROS/pages/47579229/Scripting) documents the available script transforms (including SHA-512, but not HMAC); [Fetch](https://help.mikrotik.com/docs/spaces/ROS/pages/8978514/Fetch) documents HTTPS certificate verification.

Apply `supabase/migrations/20261206120000_router_enrollment_steps.sql` before deploying this code. New session creation requires the existing `ENCRYPTION_KEY`; do not rotate it while encrypted session secrets are outstanding. Existing issued sessions created before this migration do not have encrypted step tokens and must be revoked/reissued.

The current implementation requires RouterOS 7.19+ and verified HTTPS. Automated tests can verify the server protocol and generated scripts, but only a real RouterOS 7.19 run can prove the console parser, `/tool fetch`, certificate-store, import, scheduler ownership, and cleanup behavior. Do not mark RouterOS compatibility or production deployment as verified until that hardware test and Render deployment SHA are recorded.
