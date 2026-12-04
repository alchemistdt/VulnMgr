#!/bin/sh
# Runs once, when the database volume is first created.
# Creates the role the app connects as: no SUPERUSER and no BYPASSRLS, so the
# Row-Level Security policies created by the migrations apply to every query it makes.
set -e
psql -v ON_ERROR_STOP=1 -v app_pw="$VM_DB_APP_PASSWORD" --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'EOSQL'
CREATE ROLE vulnmgr_app LOGIN PASSWORD :'app_pw' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
ALTER SCHEMA public OWNER TO vulnmgr_app;
REVOKE ALL ON DATABASE vulnmgr FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE vulnmgr TO vulnmgr_app;
EOSQL
