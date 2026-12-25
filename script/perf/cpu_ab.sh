#!/usr/bin/env bash
# W6: CPU cost per request of the web container (cgroup cpu.stat, robust to host noise), A/B by
# environment. Each arm: restart web with the given env, warm up, 300 transfers/s for 20 s.
#   bin/dlock script/perf/cpu_ab.sh "OTEL_ENDPOINT=" "" "OTEL_ENDPOINT=" ""
set -uo pipefail
cd "$(dirname "$0")/../.."
usage() { docker compose exec -T "$1" sh -c 'grep usage_usec /sys/fs/cgroup/cpu.stat' | awk '{print $2}'; }
for arm in "$@"; do
  env $arm docker compose up -d --no-deps web >/dev/null 2>&1
  for _ in $(seq 1 60); do docker compose ps web --format '{{.Status}}' | grep -q healthy && break; sleep 2; done
  docker compose exec -T web sh -c 'cat > /tmp/f.rb && bin/rails runner /tmp/f.rb' < bench/fixtures.rb 2>/dev/null | tail -1 > bench/fixtures.json
  docker compose --profile bench run --rm -q k6 run -q -e RATE=100 -e DUR=15s /bench/w3_p2p_const.js >/dev/null 2>&1 || true
  w0=$(usage web); d0=$(usage db)
  docker compose --profile bench run --rm -q k6 run -q -e RATE=300 -e DUR=20s --summary-export /bench/results/cpu_ab.json /bench/w3_p2p_const.js >/dev/null 2>&1 || true
  w1=$(usage web); d1=$(usage db)
  python3 - "$arm" "$w0" "$w1" "$d0" "$d1" "$(uptime | sed -E 's/.*load averages?: ([0-9.]+).*/\1/')" <<'PY'
import json, sys
arm, w0, w1, d0, d1, load = sys.argv[1:]
m = json.load(open("bench/results/cpu_ab.json"))["metrics"]; n = m["http_reqs"]["count"]; d = m["http_req_duration"]
print(f"arm=[{arm or 'default (tracing on)'}] load1={load} reqs={n} p50={d['med']:.1f} p95={d['p(95)']:.1f} web_cpu_ms_per_req={(int(w1)-int(w0))/1000/n:.2f} db_cpu_ms_per_req={(int(d1)-int(d0))/1000/n:.2f}")
PY
done
docker compose up -d --no-deps web >/dev/null 2>&1
