# HotBando Provisioning and Customer Traffic Architecture

## Router provisioning and status evidence

```mermaid
flowchart LR
  A[Admin issues enrollment] --> B[Preparation: serial / version / clock / HTTPS]
  B --> C[POST /api/zero-touch/prepare]
  C --> D[Registration script]
  D --> E[POST /api/zero-touch/register]
  E --> F[(Supabase PostgreSQL: router + scoped credentials)]
  F --> G[Owner approval / connectRouter]
  G --> H[WireGuard peer publish]
  H --> I[Ubuntu host agent]
  I --> J[wg0 managed peer + observed handshake]
  G --> K[Router poll script]
  K --> L[POST /api/zero-touch/provision/status]
  L --> M[POST /api/zero-touch/provision]
  M --> N[RouterOS imports full generated config]
  N --> O[Authenticated heartbeat]
  O --> F
  J --> P[GET /api/admin/routers/status-all]
  O --> P
  F --> P
  P --> Q[Vue router fleet]
  Q --> R[Click detail: direct RouterOS API probe]
```

## Customer traffic path

```mermaid
flowchart LR
  A[Unauthenticated Wi-Fi device] --> B[Radio attached to HotBando bridge]
  B --> C[HotBando DHCP lease and DNS]
  C --> D[MikroTik HotSpot on bridge]
  D --> E[HotSpot login.html redirect]
  E --> F[https://pure-hotbando.onrender.com/hotspot]
  F --> G[POST /api/hotspot/login]
  G --> H[Entitlement / voucher / ad reward validation]
  H --> I[RouterOS HotSpot user / RADIUS authorization]
  I --> J[Firewall/NAT-authorized internet]
  I --> K[Session and accounting records]
  K --> L[Admin dashboard]
```

The customer path is conditional on the router having the bridge, address, DHCP, DNS, HotSpot server/profile, firewall/NAT, and login file. The operator-provided router checks showed those HotBando objects absent in that captured state. Code generation does not prove those objects were imported.

## Principal source locations

- Preparation, registration, wait/poll, heartbeat, and full RouterOS generators: `utils/routerProvision.js`.
- Enrollment, status poll, configuration delivery, and heartbeat HTTP handlers: `routes/zeroTouch.js`.
- Supabase router schema and migrations: `database/schema.postgres.sql`, `supabase/migrations/`.
- Server WireGuard peer and host-agent integration: `utils/wireguard.js`, `utils/wireguardHostAgentClient.js`.
- Authenticated customer login endpoint: `routes/hotspotApi.js`; login entitlement flow: `controllers/hotspotController.js`.
- Admin router API: `routes/routerRoutes.js`, `controllers/adminController.js`.
- Admin fleet and details rendering: `frontend/src/views/admin/Routers.vue`.

The diagram describes intended source flow. It is not proof of current Render, host, or router runtime connectivity.
