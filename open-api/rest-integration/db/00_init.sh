#!/usr/bin/env bash
# Runs once, when the Postgres container starts with an empty data volume.
#
# 1. Creates one login role and one database per service:
#      auth_app  owns auth_db   (used by auth-server)
#      order_app owns order_db  (used by order-service)
#    Each role can connect ONLY to its own database, so "order-service never
#    reads auth_db" is enforced by Postgres, not just by convention.
#
# 2. Applies db/auth/*.sql to auth_db and db/order/*.sql to order_db, in file
#    name order, connected AS the service's role, so the service's role owns
#    every table it creates (no GRANT juggling).
set -eo pipefail

: "${AUTH_DB_PASSWORD:?AUTH_DB_PASSWORD is not set}"
: "${ORDER_DB_PASSWORD:?ORDER_DB_PASSWORD is not set}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<SQL
CREATE ROLE auth_app  LOGIN PASSWORD '${AUTH_DB_PASSWORD}';
CREATE ROLE order_app LOGIN PASSWORD '${ORDER_DB_PASSWORD}';

CREATE DATABASE auth_db  OWNER auth_app;
CREATE DATABASE order_db OWNER order_app;

-- By default every role (PUBLIC) may connect to every database.
-- Take that away, so only the owner (and the superuser) can connect.
REVOKE CONNECT ON DATABASE auth_db  FROM PUBLIC;
REVOKE CONNECT ON DATABASE order_db FROM PUBLIC;
SQL

apply_dir() {
  local db="$1" role="$2" dir="$3"
  for f in "$dir"/*.sql; do
    [ -e "$f" ] || continue   # folder has no .sql files yet
    echo "init: applying $f to $db as $role"
    psql -v ON_ERROR_STOP=1 --username "$role" --dbname "$db" -f "$f"
  done
}

apply_dir auth_db  auth_app  /docker-entrypoint-initdb.d/auth
apply_dir order_db order_app /docker-entrypoint-initdb.d/order
