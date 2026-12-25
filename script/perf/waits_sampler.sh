#!/usr/bin/env bash
# Sample Postgres wait events of the app role every 0.5 s for N samples (W3 diagnostics).
#   script/perf/waits_sampler.sh 120 > out.txt
n=${1:-60}
for _ in $(seq 1 "$n"); do
  docker compose exec -T db psql -X -A -t -F' ' -U qasidpay -d qasidpay_production -c \
    "SELECT extract(epoch from now())::int, coalesce(wait_event_type,'CPU'), coalesce(wait_event, state), count(*) FROM pg_stat_activity WHERE usename='qasidpay_app' AND state <> 'idle' GROUP BY 2,3"
  sleep 0.5
done
