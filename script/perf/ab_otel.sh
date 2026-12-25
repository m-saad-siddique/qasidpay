#!/usr/bin/env bash
# W6: A/B the cost of tracing + structured events on the P2P smoke bench (300/s, 20 s).
#   bin/dlock script/perf/ab_otel.sh "off on off on"
set -uo pipefail
cd "$(dirname "$0")/../.."
for v in ${1:-off on}; do
  if [ "$v" = off ]; then OTEL_ENDPOINT= docker compose up -d --no-deps web >/dev/null 2>&1; else docker compose up -d --no-deps web >/dev/null 2>&1; fi
  for _ in $(seq 1 60); do docker compose ps web --format '{{.Status}}' | grep -q healthy && break; sleep 2; done
  docker compose exec -T web sh -c 'cat > /tmp/f.rb && bin/rails runner /tmp/f.rb' < bench/fixtures.rb 2>/dev/null | tail -1 > bench/fixtures.json
  docker compose --profile bench run --rm -q k6 run -q -e RATE=60 -e DUR=10s /bench/w3_p2p_const.js >/dev/null 2>&1 || true   # warm-up
  l=$(uptime | sed -E 's/.*load averages?: ([0-9.]+).*/\1/')
  docker compose --profile bench run --rm -q k6 run -q -e RATE=300 -e DUR=20s --summary-export /bench/results/ab_$v.json /bench/w3_p2p_const.js >/dev/null 2>&1 || true
  python3 -c "import json;m=json.load(open('bench/results/ab_$v.json'))['metrics'];d=m['http_req_duration'];print('otel=$v load1=$l p50=%.1f p95=%.1f rps=%.1f dropped=%s'%(d['med'],d['p(95)'],m['http_reqs']['rate'],m.get('dropped_iterations',{}).get('count',0)))"
done
docker compose up -d --no-deps web >/dev/null 2>&1
