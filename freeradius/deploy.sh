#!/usr/bin/env bash
# Install the PostgreSQL-backed FreeRADIUS service on Debian/Ubuntu.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then echo 'Run this script with sudo.' >&2; exit 1; fi
: "${DATABASE_URL:?Set DATABASE_URL from Supabase Connect before applying the schema}"
: "${DB_HOST:?Set DB_HOST from the same Supabase Connect details}"
: "${DB_USER:?Set DB_USER from the same Supabase Connect details}"
: "${DB_PASSWORD:?Set DB_PASSWORD from the same Supabase Connect details}"
DB_PORT=${DB_PORT:-5432}
DB_NAME=${DB_NAME:-postgres}
DB_SSLMODE=${DB_SSLMODE:-require}
RADIUS_SECRET=${RADIUS_SECRET:?Set a unique shared secret for your MikroTik NAS clients}
export DB_HOST DB_PORT DB_NAME DB_USER DB_PASSWORD DB_SSLMODE

FR_CONF_DIR=/etc/freeradius/3.0
FR_SQL_CONF_DIR="$FR_CONF_DIR/mods-config/sql/main/postgresql"
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

echo '[1/7] Installing FreeRADIUS PostgreSQL and Perl DBI drivers...'
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq freeradius freeradius-postgresql libdbi-perl libdbd-pg-perl postgresql-client gettext-base

echo '[2/7] Applying the PostgreSQL schema and RADIUS views...'
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f "$PROJECT_DIR/database/schema.postgres.sql" >/dev/null

echo '[3/7] Installing PostgreSQL SQL queries and module configuration...'
mkdir -p "$FR_SQL_CONF_DIR"
cp "$PROJECT_DIR/freeradius/sql/postgresql/queries.conf" "$FR_SQL_CONF_DIR/queries.conf"
envsubst '${DB_HOST} ${DB_PORT} ${DB_NAME} ${DB_USER} ${DB_PASSWORD}' \
  < "$PROJECT_DIR/freeradius/mods-available/sql" > "$FR_CONF_DIR/mods-available/sql"

echo '[4/7] Installing the HotBando site, Perl accounting module, and dictionary...'
cp "$PROJECT_DIR/freeradius/sites-available/hotbando" "$FR_CONF_DIR/sites-available/hotbando"
cp "$PROJECT_DIR/freeradius/perl/hotbando_auth.pl" "$FR_CONF_DIR/mods-config/perl/hotbando_auth.pl"
cp "$PROJECT_DIR/freeradius/perl/HotBandoAccounting.pm" "$FR_CONF_DIR/mods-config/perl/HotBandoAccounting.pm"
cp "$PROJECT_DIR/freeradius/mods-available/perl" "$FR_CONF_DIR/mods-available/perl"
cp "$PROJECT_DIR/freeradius/dictionary.hotbando" "$FR_CONF_DIR/dictionary.hotbando"
grep -q 'dictionary.hotbando' "$FR_CONF_DIR/dictionary" || echo '$INCLUDE dictionary.hotbando' >> "$FR_CONF_DIR/dictionary"
envsubst '${RADIUS_SECRET}' < "$PROJECT_DIR/freeradius/clients.conf" >> "$FR_CONF_DIR/clients.conf"

echo '[5/7] Enabling SQL, Perl, and the HotBando site...'
ln -sf "$FR_CONF_DIR/mods-available/sql" "$FR_CONF_DIR/mods-enabled/sql"
ln -sf "$FR_CONF_DIR/mods-available/perl" "$FR_CONF_DIR/mods-enabled/perl"
rm -f "$FR_CONF_DIR/sites-enabled/default"
ln -sf "$FR_CONF_DIR/sites-available/hotbando" "$FR_CONF_DIR/sites-enabled/hotbando"

# Keep Perl's DBI::Pg connection settings available to systemd as well.
# A mode-0600 EnvironmentFile avoids putting credentials in the unit file.
install -d -m 0700 /etc/hotbando
python3 - <<'PY'
import os
from pathlib import Path

keys = ('DB_HOST', 'DB_PORT', 'DB_NAME', 'DB_USER', 'DB_PASSWORD', 'DB_SSLMODE')
def quote(value):
    if '\n' in value or '\r' in value:
        raise SystemExit('Database settings may not contain line breaks')
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'

Path('/etc/hotbando/freeradius.env').write_text(''.join(f'{key}={quote(os.environ[key])}\n' for key in keys))
Path('/etc/hotbando/freeradius.env').chmod(0o600)
dropin = Path('/etc/systemd/system/freeradius.service.d')
dropin.mkdir(parents=True, exist_ok=True)
(dropin / 'hotbando.conf').write_text('[Service]\nEnvironmentFile=/etc/hotbando/freeradius.env\n')
PY
systemctl daemon-reload

echo '[6/7] Validating FreeRADIUS configuration...'
export PGSSLMODE="$DB_SSLMODE"
freeradius -XC

echo '[7/7] Restarting and enabling FreeRADIUS...'
systemctl restart freeradius
systemctl enable freeradius
systemctl is-active --quiet freeradius
echo 'FreeRADIUS installed. Verify a test authentication and accounting Start/Interim/Stop against Supabase before serving customers.'
