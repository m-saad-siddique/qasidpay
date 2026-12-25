#!/usr/bin/env bash
# W3: measure Puma workers x threads x JIT on the P2P path (constant arrival rate).
#
#   bin/dlock script/perf/puma_matrix.sh "6:10:yjit 8:5:yjit 10:5:yjit 8:5:zjit" [RATE] [DURATION]
#
# Each config: recreate web with WEB_CONCURRENCY/WEB_THREADS/RUBY_JIT, warm up 5 s,
# then k6 bench/w3_p2p_const.js. One line per config -> docs/evidence/W3-puma-matrix.txt
set -euo pipefail
cd "$(dirname "$0")/../.."
configs=${1:?configs}; rate=${2:-450}; dur=${3:-30s}
out=docs/evidence/W3-puma-matrix.txt
echo "# $(date -u +%FT%TZ) rate=$rate/s duration=$dur  (workers:threads:jit)  ${NOTE:-}" >> "$out"
last=0
for c in $configs; do
  IFS=: read -r w t j <<< "$c"
  # the AML velocity rule (10 transfers/user/minute) must not leak from the previous run
  while [ $(( $(date +%s) - last )) -lt 62 ]; do sleep 2; done
  WEB_CONCURRENCY=$w WEB_THREADS=$t RUBY_JIT=$j docker compose up -d --no-deps web >/dev/null 2>&1
  for _ in $(seq 1 90); do docker compose ps web --format '{{.Status}}' | grep -q healthy && break; sleep 2; done
  # fresh fixtures: API sessions expire after 15 min idle (Session::IDLE_TIMEOUT)
  docker compose exec -T web sh -c 'cat > /tmp/f.rb && bin/rails runner /tmp/f.rb' < bench/fixtures.rb 2>/dev/null | tail -1 > bench/fixtures.json
  docker compose --profile bench run --rm -q k6 run -q -e RATE=100 -e DUR=5s /bench/w3_p2p_const.js >/dev/null 2>&1 || true
  docker compose --profile bench run --rm -q k6 run -e RATE="$rate" -e DUR="$dur" --summary-export /bench/results/w3_matrix.json /bench/w3_p2p_const.js >/dev/null 2>&1 || true
  last=$(date +%s)
  python3 - "$c" >> "$out" <<'PY'
import json, sys
m = json.load(open("bench/results/w3_matrix.json"))["metrics"]
d, r = m["http_req_duration"], m["http_reqs"]
drop = m.get("dropped_iterations", {}).get("count", 0)
fail = m.get("http_req_failed", {}).get("value", 0)
print(f"{sys.argv[1]:<12} rps={r['rate']:7.1f}  med={d['med']:7.1f}ms  p95={d['p(95)']:7.1f}ms  p99={d['p(99)']:7.1f}ms  dropped={drop:<5} failed={100*fail:.2f}%")
PY
  tail -1 "$out"
done
