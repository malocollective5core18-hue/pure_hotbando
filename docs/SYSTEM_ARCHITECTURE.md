# HotBando System Architecture

**Audit baseline:** `1aefdeb` (`master_02`, 2026-12-03); PostgreSQL migration branch adds the Supabase-compatible implementation.
**Evidence:** repository source, configuration, schema, tests, and local PostgreSQL 16 integration checks. No production host, live router, Supabase project, or provider credentials were accessed.

## Runtime topology in this repository

This branch changes the Node.js/Express and Vue platform to PostgreSQL, with Supabase supported through `DATABASE_URL`. Docker Compose uses PostgreSQL 17 for local/self-hosted deployments. Express sessions and FreeRADIUS accounting use PostgreSQL. Redis remains an optional cache; the application session store is PostgreSQL-backed. This is a code-level migration, not a transfer of any existing MySQL data. The actual Supabase project, credentials, and deployed revision remain unverified.

```text
Browser / captive portal
  ├─ Vue SPA (frontend/src, served from frontend/dist)
  └─ HTTP(S) through Nginx → Express (index.js, port 3000)
       ├─ PostgreSQL / Supabase (users, packages, transactions, sessions, router records)
       ├─ Redis (optional cache)
       ├─ ClickPesa (outbound API + inbound webhook)
       ├─ MikroTik RouterOS (direct RouterOS API or collector tunnel)
       └─ background schedulers (payment reconciliation, expiry and router status)

MikroTik NAS ──RADIUS/UDP 1812,1813──> FreeRADIUS
    └─ DHCP, HotSpot, firewall, NAT, WAN and client traffic remain router-side
FreeRADIUS ──SQL/DBI──> same PostgreSQL application schema

Router collector on customer LAN ──outbound WebSocket──> Express collector tunnel
Host WireGuard watcher ← peer descriptors written by Express (Docker shared mount)
```

The diagram records configured/source paths, not proof that a production deployment has these exact components or that a client has internet access.

## Repository responsibilities

| Area | Responsibility and important files |
| --- | --- |
| Backend entry and middleware | `index.js`: Express app/server, security/body/session middleware, route mounts, health endpoint, SPA handling, not-found/error handlers, scheduler startup. |
| Database | `config/database.js`: PostgreSQL pool and MySQL-to-PostgreSQL compatibility adapter. `database/schema.postgres.sql` and `supabase/migrations/`: PostgreSQL schema sources. Legacy MySQL schema/migrations remain for historical migration reference. |
| Frontend | `frontend/src/main.js`, `frontend/src/router/index.js`, `frontend/src/api/client.js`, `frontend/src/stores/`, `frontend/src/views/`, `frontend/src/components/`. Production static output is `frontend/dist/`; it can be stale relative to source until rebuilt. |
| HTTP route layer | `routes/`: API route maps and some route-local logic. Mounted in `index.js`; the mount prefix plus local path is the public endpoint. |
| Controllers | `controllers/`: user, hotspot, admin, router, wallet, and payment request processing. Several routes also contain business logic directly. |
| Domain services/utilities | `services/paymentFulfillment.js`, `services/paymentReconciler.js`, `services/routerSplit.js`; `utils/packageEntitlement.js`, `utils/pendingGrants.js`, `utils/mikrotik.js`, `utils/routerProvision.js`, `utils/collectorTunnel.js`, and other shared helpers. There is no single service layer used by all features. |
| Router collector | `collector/server.js` and `routes/routerFleet.js` / `utils/collectorTunnel.js`: reverse WebSocket path for routers on customer LANs. Collector is separately packaged. |
| FreeRADIUS | `freeradius/sites-available/hotbando`: auth/accounting pipeline. `freeradius/perl/hotbando_auth.pl`: custom entitlement, PAP/MAC auth, reply attributes, and byte accounting. `freeradius/mods-available/sql`, `freeradius/sql/postgresql/queries.conf`, `freeradius/clients.conf`, and `freeradius/Dockerfile`: PostgreSQL integration and container setup. |
| Router configuration | `utils/routerProvision.js`, `routes/setupWizard.js`, `routes/autoDetect.js`, `routes/mikrotikSetup.js`, `routes/zeroTouch.js`, `routes/routerRoutes.js`, `routes/routerFleet.js`, and `config/mikrotik.js`. Generated RouterOS script paths must be treated separately because they can create different live configurations. |
| Deployment | `Dockerfile`, `docker-compose.yml`, `docker-compose.prod.yml`, `nginx/`, `config/nginx.conf`, `freeradius/Dockerfile`, `scripts/`, `scripts/systemd/`. Compose defines PostgreSQL, Redis, app, FreeRADIUS, Nginx, and backup containers. |
| Tests | `tests/*.test.js` with Jest (`jest.config.js`). Existing tests mostly mock database/router integrations and check source/script contracts. No ClickPesa, live RADIUS, or customer internet end-to-end test is present in the baseline suite. |
| Observability | `utils/logger.js`, request logging and final error middleware in `index.js`, `utils/logRedaction.js`, `utils/monitoring.js`, `utils/health.js`. No universal correlation ID propagation is established by the inspected baseline. |

## Request lifecycle

1. `index.js` creates the Express app, HTTP server, and collector tunnel. It applies Helmet/custom security headers, JSON and form parsers, body sanitization, static serving, a PostgreSQL-backed session store, API rate limiting, CSRF checks, and global request logging.
2. API routers are mounted under prefixes in `index.js`, for example `/api/hotspot`, `/api/clickpesa`, `/api/webhooks`, `/api/router-fleet`, and `/api/zero-touch`. Resolve the actual endpoint by combining the mount and router path.
3. Vue API calls use `frontend/src/api/client.js`; route guards and session state live in `frontend/src/router/index.js` and `frontend/src/stores/`.
4. A route may call a controller or perform database/business operations inline. Controllers call PostgreSQL, helpers, or external integrations and shape an HTTP response.
5. The global 404 handler returns JSON for `/api/*`; the final error middleware logs a stack and returns a generic 500 JSON response. Many handlers catch errors themselves, so the final middleware does not observe every failure.

## Prepaid customer flow — implemented path

### Portal identity and application login

- MikroTik HotSpot and DNS/walled-garden configuration are emitted from `utils/routerProvision.js`; portal redirects arrive at `/hotspot` with router-provided query context.
- Vue initializes the browser session through `frontend/src/stores/hotspot.js` → `hotspotGet('/session')` → `GET /api/hotspot/session` (`routes/hotspotApi.js`). Router candidates are checked against active `mikrotiks` records; MAC/router/session data are kept in the Express session.
- Login is `frontend/src/views/hotspot/Login.vue` → `hotspotPost('/login')` → `POST /api/hotspot/login` → `controllers/hotspotController.loginUser`.
- `loginUser` validates a customer phone/password, resolves a known router and MAC (including an API lookup fallback), updates user binding fields, regenerates the web session, then attempts best-effort RouterOS user setup. A failed RouterOS setup is caught and does not prevent `{ success: true }` from being returned. Therefore this HTTP success proves the application login/session, not RADIUS Access-Accept, an active HotSpot session, or WAN access.
- `frontend/src/views/hotspot/Login.vue` refreshes dashboard state and navigates after the API call. A web session is not proof of a router-authenticated session.

### Entitlement and RADIUS

- Paid package activation is shared through `utils/packageEntitlement.js` and `services/paymentFulfillment.js`; admin/ad reward paths are in `controllers/hotspotController.js` and associated handlers. Main entitlement state is on `users`: `usage_until`, `paid_data_limit_bytes`, `paid_bytes_remaining`, and `free_bytes`.
- MikroTik is configured to use RADIUS auth/accounting in `utils/routerProvision.js` (auth 1812, accounting 1813, interim update configured at 30 seconds in the generated script).
- FreeRADIUS listens on both ports in `freeradius/sites-available/hotbando`. `authorize` calls Perl; PAP authentication calls Perl; post-auth calls Perl and SQL; accounting calls SQL then Perl.
- `freeradius/perl/hotbando_auth.pl` authorizes active customer phone or normalized MAC identities against entitlement fields, emits `Session-Timeout` and `Mikrotik-Total-Limit` reply attributes, then deducts cumulative input/output octet deltas from PostgreSQL on interim and stop packets.
- The application does not itself implement the router's DHCP lease, bridge/wireless, WAN, default route, DNS forwarding, firewall/NAT, or actual internet path. Those are RouterOS state and production network behavior.

## Payment and fulfillment flow (ClickPesa preserved)

- Customer UI calls `/api/clickpesa/preview` and `/api/clickpesa/pay`; implementation is `routes/clickpesa.js` and `controllers/clickpesaController.js`, with API/checksum/client behavior in `utils/clickpesa.js`.
- Transactions are stored in `clickpesa_transactions`. Callback routes include `/api/clickpesa/webhook` and `/api/webhooks/clickpesa`; webhook verification/event behavior is in `controllers/clickpesaWebhookController.js`.
- The newer callback path verifies signature/checksum or checks status with ClickPesa when secrets are not configured; it stores `payment_events`, then calls `services/paymentFulfillment.js` in a transaction. It locks the order, validates paid amount/currency, updates package/wallet/gift entitlement and processed state, then attempts router auto-connect after commit.
- The older `/api/clickpesa/webhook` path is also mounted and updates status before invoking `controllers/clickpesaController.processAndActivate`. Status/confirm and the periodic `services/paymentReconciler.js` are additional fulfillment/recovery paths. These are separate code paths and must be kept contract-compatible.
- `index.js` starts scheduler(s) only after server startup (see `utils/expiryScheduler.js` and `utils/routerStatusMonitor.js`); `paymentReconciler.js` is invoked from its scheduler integration. Verify actual startup/deployment behavior before assuming these jobs are active.
- Source inspection and mocked regression tests do not prove live provider operation. The operator reports ClickPesa works; this audit preserves its provider integration and treats live operation as reported, not independently verified.

## Background and asynchronous operations

- ClickPesa webhook and polling/reconciliation paths may run the same effective fulfillment; DB transaction and order `processed` state are intended to make fulfillment idempotent.
- Router auto-connect after fulfillment is best-effort and deliberately runs after DB commit with timeout (`services/paymentFulfillment.js`).
- Router collector tunnels carry requests over outbound WebSockets (`utils/collectorTunnel.js`, `collector/server.js`, `routes/routerFleet.js`).
- In the supported Docker-on-VPS layout, WireGuard peer descriptors are shared into the app container; the host `scripts/hotbando-wg-apply` validates/applies them through systemd units under `scripts/systemd/`. This host path/status bind-mount architecture is not available to a separately hosted Render Web Service; see [Render WireGuard requirements](RENDER_WIREGUARD.md). No remote host agent is currently implemented.
- Router freshness monitoring and expired-package jobs are in `utils/routerStatusMonitor.js` and `utils/expiryScheduler.js`.

## Data and trust boundaries

- Browser input is untrusted. Portal router/MAC hints are inputs, and source code generally checks router registration before persisting bindings. Router API operations use configured credentials and a direct or collector route.
- Payment callbacks are untrusted until verified; event payloads are persisted by the newer webhook path. Provider API responses are a separate trust boundary.
- FreeRADIUS and the web app share the PostgreSQL database but execute separate queries and transactions. Schema/timezone changes must be compatible with both.
- RouterOS scripts may modify actual customer network configuration. Static generation tests are not evidence that a live RouterOS version accepted the script.
- Production domain, host paths, database engine, deployed commit, and router configuration have not been independently verified in this environment.

## Error tracing status

The baseline had a global request logger and generic final error handler, plus a file-based logger and selected redaction. This branch adds a server-generated HTTP request ID in `middleware/requestContext.js`, returns it as `X-Request-ID`, and includes it in global request logs and the final unhandled-error body. It does not yet add an error code to every locally caught error response, nor does it propagate the HTTP ID into asynchronous jobs, ClickPesa provider calls, RADIUS, or MikroTik. RADIUS uses its NAS/session identifiers and the stable `HB-RADIUS-ACCOUNTING-001` error code at the changed accounting boundary. See root `erro_trace_skills.md` for investigation practice; docs distinguish implemented coverage from future requirements.

The RADIUS accounting path now locks per-session counters and per-customer balance rows inside its transaction, returns a module failure on DB persistence errors, and logs the accounting error code. The application expiry scheduler no longer performs a second balance deduction from FreeRADIUS disconnect logs. Source-level helper and scheduler tests cover cumulative counter deltas, paid/free allocation rules, and single-writer behavior. A DBI::Pg accounting Start/Interim/Stop cycle has run against local PostgreSQL; concurrent production traffic and Supabase behavior remain unverified.
