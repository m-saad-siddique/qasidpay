#!/usr/bin/env bash
# PgBouncer admin console (SHOW POOLS / STATS ...) without printing its password:
# the auth line goes from the pgbouncer container's tmpfs straight into psql's env.
#   script/perf/pgbouncer_show.sh "SHOW POOLS"
cd "$(dirname "$0")/../.."
docker compose exec -T pgbouncer cat /tmp/pgbouncer/userlist.txt | \
  docker compose exec -T db sh -c 'read -r l; PGPASSWORD=$(echo "$l" | cut -d"\"" -f4) psql -X -h pgbouncer -p 6432 -U qasidpay_pgbouncer -d pgbouncer -c "$0"' "${1:-SHOW POOLS}"
