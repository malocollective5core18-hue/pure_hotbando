#!/bin/sh

# PostgreSQL daily backup; uses DATABASE_URL for Supabase or libpq PG* settings
# for the local Compose database. This process never prints connection secrets.
set -eu
BACKUP_DIR=/backups
RETENTION_DAYS=${BACKUP_RETENTION_DAYS:-7}
DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="${BACKUP_DIR}/hotbando_${DATE}.sql.gz"
RAW_FILE="${BACKUP_DIR}/hotbando_${DATE}.sql"

log() { echo "[$(date)] $*"; }
mkdir -p "$BACKUP_DIR"

DB_READY=0
for i in $(seq 1 60); do
    if [ -n "${DATABASE_URL:-}" ]; then
        pg_isready -d "$DATABASE_URL" >/dev/null 2>&1 && DB_READY=1 || true
    else
        pg_isready -h "${PGHOST:-db}" -p "${PGPORT:-5432}" -U "${PGUSER:-postgres}" -d "${PGDATABASE:-hotbando}" >/dev/null 2>&1 && DB_READY=1 || true
    fi
    [ "$DB_READY" -eq 1 ] && break
    log "Waiting for PostgreSQL (attempt ${i}/60)..."
    sleep 5
done
[ "$DB_READY" -eq 1 ] || { log 'ERROR: PostgreSQL not reachable; backup aborted.'; exit 1; }

if [ -n "${DATABASE_URL:-}" ]; then
    pg_dump --no-owner --no-acl --dbname="$DATABASE_URL" > "$RAW_FILE"
else
    pg_dump --no-owner --no-acl > "$RAW_FILE"
fi
gzip "$RAW_FILE"
gzip -t "$BACKUP_FILE"
log "PostgreSQL backup completed: $(basename "$BACKUP_FILE") ($(du -h "$BACKUP_FILE" | cut -f1))"

# The host GCS sync job uploads the shared backup volume off-site.
find "$BACKUP_DIR" -name 'hotbando_*.sql.gz' -mtime "+${RETENTION_DAYS}" -delete
find "$BACKUP_DIR" -name 'manual_test.sql.gz' -delete
log 'Next backup in 24 hours.'
sleep 86400
