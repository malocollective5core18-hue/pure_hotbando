# Connect HotBando to Supabase

This branch uses PostgreSQL for the Node.js application, sessions, FreeRADIUS accounting, and local Docker database. It includes a Supabase migration at `supabase/migrations/20261205000000_initial_schema.sql`.

## 1. Copy the Supabase connection values

In the Supabase dashboard, open **Connect** and copy the PostgreSQL URI. For a long-running DigitalOcean server, use the direct URI when the server can reach IPv6; use the **Session pooler** URI when the server is IPv4-only. Keep `sslmode=require`. Do not use the transaction pooler for this persistent Express/FreeRADIUS setup.

Set `DATABASE_URL` in the server's private environment or `.env` file. URL-encode reserved characters in the URI password. Never put this value in browser code, `VITE_*` variables, or Git.

```dotenv
DATABASE_URL=postgresql://...copied-from-Supabase-Connect...?sslmode=require
DB_POOL_SIZE=10
DB_SESSION_TIMEZONE=Africa/Dar_es_Salaam
DB_SSLMODE=require
```

The app's PostgreSQL session store uses the same `DATABASE_URL` and the `sessions` table created by the migration.

## 2. Apply the schema

For a new, empty Supabase database, either run the migration through the Supabase SQL Editor or link this repository with the Supabase CLI and run `supabase db push`.

Alternatively, with `DATABASE_URL` set on a trusted server, run:

```bash
npm ci
npm run db:setup
```

The setup also inserts starter settings, package rows, and a default super-admin account (`+255700000000`, password `Admin@123`). Change that password immediately. Do not run this starter-data setup against a production database containing existing records. This schema application does not copy rows from MySQL; production data needs a separately planned and verified migration.

## 3. Configure FreeRADIUS for the same database

FreeRADIUS's Perl DBI connection uses discrete settings rather than the Node URI. Set these from the same Supabase Connect panel in the deployment secret store:

```dotenv
RADIUS_DB_HOST=the-host-from-Connect
RADIUS_DB_PORT=5432
RADIUS_DB_NAME=postgres
RADIUS_DB_USER=the-user-from-Connect
RADIUS_DB_PASSWORD=the-unencoded-database-password
DB_SSLMODE=require
```

Use the pooler's host and username when selecting the Supabase Session pooler. Keep the database password private. The Docker entrypoint passes `DB_SSLMODE` to libpq and substitutes the database settings into FreeRADIUS's PostgreSQL SQL module configuration.

## 4. Validate before moving traffic

Build and check the RADIUS service, then verify customer authentication and a complete accounting Start/Interim/Stop cycle against the actual Supabase project. Also verify payment fulfillment, web sessions, scheduled jobs, backups, and the application workflows your deployment uses. Existing MySQL migration/maintenance scripts are legacy and should not be used for this PostgreSQL deployment.

The repository migration has been exercised against local PostgreSQL 16, including schema application, sessions, SQL translation, and a DBI::Pg accounting cycle. It has not been connected to your Supabase project, and no existing MySQL production data has been transferred.
