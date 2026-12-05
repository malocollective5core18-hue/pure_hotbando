#!/bin/sh
# HotBando FreeRADIUS entrypoint
# Substitutes environment variables in config files before starting

# Values in a connection string may contain sed replacement characters.
escape_sed_replacement() { printf '%s' "$1" | sed 's/[\\/&]/\\\\&/g'; }
DB_HOST_ESC=$(escape_sed_replacement "${DB_HOST:-db}")
DB_PORT_ESC=$(escape_sed_replacement "${DB_PORT:-5432}")
DB_NAME_ESC=$(escape_sed_replacement "${DB_NAME:-hotbando}")
DB_USER_ESC=$(escape_sed_replacement "${DB_USER:-postgres}")
DB_PASSWORD_ESC=$(escape_sed_replacement "${DB_PASSWORD:-}")

# libpq uses PGSSLMODE for both rlm_sql_postgresql and DBD::Pg.
export PGSSLMODE="${DB_SSLMODE:-require}"

# Substitute environment variables in RADIUS and SQL configuration files.
for f in /etc/raddb/clients.conf /etc/raddb/mikrotik.secret /etc/raddb/mods-enabled/sql; do
    if [ -f "$f" ]; then
        sed -i "s|\${DB_HOST}|$DB_HOST_ESC|g; s|\${DB_PORT}|$DB_PORT_ESC|g; s|\${DB_NAME}|$DB_NAME_ESC|g; s|\${DB_USER}|$DB_USER_ESC|g; s|\${DB_PASSWORD}|$DB_PASSWORD_ESC|g" "$f"
        if [ -n "${RADIUS_SECRET:-}" ]; then
            RADIUS_SECRET_ESC=$(escape_sed_replacement "$RADIUS_SECRET")
            sed -i "s|\${RADIUS_SECRET}|$RADIUS_SECRET_ESC|g" "$f"
        fi
    fi
done

exec freeradius -f "$@"
