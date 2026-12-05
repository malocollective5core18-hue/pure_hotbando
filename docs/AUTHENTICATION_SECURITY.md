# Authentication and authorization notes

This guide describes the behavior in this MySQL-based application snapshot. It is not evidence of a live Render deployment or PostgreSQL support.

## Sessions and cookies

- The active server configures `express-session` with the MySQL session store, `resave: false`, and `saveUninitialized: false`.
- Production startup requires `SESSION_SECRET` with at least 32 bytes. Do not rotate it casually: rotating it invalidates existing sessions.
- Production cookies are `Secure`, `HttpOnly`, `SameSite=Lax`, and path `/`. `COOKIE_SECURE=true` enables Secure cookies outside production.
- Successful admin/partner login, reseller login/registration, and hotspot login/registration regenerate the session identifier. Reseller authentication awaits a successful save before responding.
- Logout is a CSRF-protected POST and clears the `hotbando.sid` cookie. Hotspot GET logout endpoints were removed.
- The active session store remains MySQL. The legacy `config/middleware.js` also uses the shared cookie and secret checks; the application entry point owns the active session mount.

## Passwords

New passwords must be at least 12 characters and no more than 72 UTF-8 bytes (the bcrypt input limit). Existing shorter passwords still authenticate; account owners should change them.

The schema no longer inserts a known super-admin password. Use `scripts/create-superuser.js` for the first admin only; it refuses to create an account if an admin already exists. Sample seed scripts require operator-provided passwords and refuse to run in production.

## CSRF, throttling, and RBAC

- Stateful API requests require the session-bound token from `GET /api/csrf`, sent as `X-CSRF-TOKEN`. Signed provider webhooks and the zero-touch router protocol use their own authentication mechanisms and are exempt from browser CSRF checks.
- The general login endpoint and reseller/hotspot login routes have per-account and per-IP throttles. These counters are in-process memory and reset on restart; they are not a distributed production limiter.
- Admin, sponsor, reseller, investor, customer, and other role middleware are in `middleware/authMiddleware.js`. Admin routers and most protected routers attach role middleware at mount/router level; public application and webhook routes are separate.

## Known gaps requiring follow-up

- The users table has reset-token fields, but this snapshot has no complete forgot-password delivery and redemption workflow. The customer `resetPassword` controller method is not routed; a secure reset flow needs a verified email/phone channel and single-use, expiring tokens.
- `database/schema.sql`, session storage, and `package.json` use MySQL. PostgreSQL compatibility and Supabase operation are not verified on this branch.
- No Render service configuration is present in this snapshot. Configure stable `SESSION_SECRET`, HTTPS, MySQL access, and health checks in the target Render service before deployment; deployment itself is not verified here.
- Existing router credentials may be stored as plaintext by legacy paths: `utils/encryption.js` intentionally returns non-encrypted legacy values unchanged. Migrate and rotate those records before claiming secret-at-rest protection.
- Login rate limiting uses an in-memory Map, which is bypassable across multiple app instances and resets after restarts. Replace it with a shared store before operating a horizontally scaled public service.
