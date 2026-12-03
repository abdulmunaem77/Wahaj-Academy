#!/usr/bin/env bash
# Create a real PostgreSQL database for WAHJ Academy:
#   * a dedicated, NON-superuser application role that owns only this database
#   * the schema (all Flask-Migrate migrations)
#   * the real reference data (launch categories) — no fictional content
# The generated password is written to .env.database (mode 0600, git-ignored); it is never printed.
#
# Needs an admin connection to PostgreSQL (a superuser or a role with CREATEROLE + CREATEDB):
#   PGHOST=localhost PGPORT=5432 PGUSER=postgres PGPASSWORD=... ./scripts/setup_postgres.sh
# Optional: DB_NAME (default wahj)  DB_USER (default wahj_app)  APP_DB_PASSWORD (default: random)
#           DB_HOST/DB_PORT = how the *application* reaches the server (default: PGHOST/PGPORT)
set -euo pipefail
cd "$(dirname "$0")/.."

DB_NAME="${DB_NAME:-wahj}"; DB_USER="${DB_USER:-wahj_app}"
[[ "$DB_NAME" =~ ^[a-z_][a-z0-9_]*$ && "$DB_USER" =~ ^[a-z_][a-z0-9_]*$ ]] || { echo "DB_NAME/DB_USER must be [a-z0-9_]" >&2; exit 2; }
APP_DB_PASSWORD="${APP_DB_PASSWORD:-$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')}"
DB_HOST="${DB_HOST:-${PGHOST:-localhost}}"; DB_PORT="${DB_PORT:-${PGPORT:-5432}}"
ADMIN=(psql -v ON_ERROR_STOP=1 -X -q -d postgres)

if "${ADMIN[@]}" -tAc "select 1 from pg_database where datname='${DB_NAME}'" | grep -q 1; then
  echo "Database '${DB_NAME}' already exists — refusing to touch it (drop it yourself if you really want a fresh one)." >&2; exit 1
fi
"${ADMIN[@]}" -v pw="$APP_DB_PASSWORD" <<SQL
select format('create role %I login password %L nosuperuser nocreatedb nocreaterole', '${DB_USER}', :'pw')
where not exists (select 1 from pg_roles where rolname='${DB_USER}') \gexec
select format('alter role %I password %L', '${DB_USER}', :'pw')
where exists (select 1 from pg_roles where rolname='${DB_USER}') \gexec
SQL
"${ADMIN[@]}" -c "create database ${DB_NAME} owner ${DB_USER} encoding 'UTF8' template template0"
"${ADMIN[@]}" -c "revoke all on database ${DB_NAME} from public"

# URL-encode the password for the connection string
ENC=$(python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$APP_DB_PASSWORD")
URL="postgresql://${DB_USER}:${ENC}@${DB_HOST}:${DB_PORT}/${DB_NAME}"
umask 077
printf 'DATABASE_URL=%s\n' "$URL" > .env.database

export FLASK_APP=wsgi.py DATABASE_URL="$URL"
FLASK="${FLASK:-flask}"
$FLASK init-db
$FLASK seed-reference
$FLASK db-status
echo
echo "Done. Connection string saved to .env.database (0600, git-ignored)."
echo "Next:  set -a; . ./.env.database; set +a;  OWNER_EMAIL=you@example.com flask create-owner"
