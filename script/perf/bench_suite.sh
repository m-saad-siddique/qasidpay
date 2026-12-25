#!/usr/bin/env bash
# W3: run the k6 suite under identical conditions and keep everything as evidence.
#
#   bin/dlock script/perf/bench_suite.sh <label> [scenario ...]
#
# label     e.g. baseline | after  -> docs/evidence/W3-<label>-<scenario>.{txt,json}
# scenarios default: throttle double_spend idempotency_storm p2p_throughput hot_merchant_after
#
# For every scenario: fresh fixtures (tokens expire), pg_stat_statements reset,
# `docker stats` sampled every 2 s while k6 runs (CPU per container), then the top
# queries by total time. Run it under bin/dlock (it restarts web for hot_merchant).
set -euo pipefail
cd "$(dirname "$0")/../.."
label=${1:?label}; shift
scenarios=("$@"); [ ${#scenarios[@]} -gt 0 ] || scenarios=(throttle double_spend idempotency_storm p2p_throughput hot_merchant_after)
out=docs/evidence; mkdir -p "$out"
psql_su() { docker compose exec -T db psql -X -q -U qasidpay -d qasidpay_production "$@"; }

web_up() {   # $1 = API per-second limit; waits until healthy
  THROTTLE_API_PER_SECOND=$1 THROTTLE_API_PER_MINUTE=$(( $1 == 50 ? 1500 : $1 * 60 )) docker compose up -d --no-deps web >/dev/null 2>&1
  for _ in $(seq 1 60); do docker compose ps web --format '{{.Status}}' | grep -q healthy && return; sleep 2; done
  echo "web not healthy" >&2; exit 1
}

fixtures() {
  docker compose exec -T web sh -c 'cat > /tmp/f.rb && bin/rails runner /tmp/f.rb' < bench/fixtures.rb | tail -1 > bench/fixtures.json
}

for s in "${scenarios[@]}"; do
  case $s in hot_merchant*|instant_settlement) web_up 1000 ;; *) web_up 50 ;; esac
  fixtures
  # warm-up (a freshly restarted Puma has cold YJIT code + empty caches): 10 s of mixed traffic
  if [ "${WARMUP:-1}" = 1 ]; then
    docker compose --profile bench run --rm -q k6 run -q -e RATE=60 -e DUR=10s /bench/w3_p2p_const.js >/dev/null 2>&1 || true
    docker compose --profile bench run --rm -q k6 run -q -e RATE=30 --duration 10s /bench/hot_merchant_after.js >/dev/null 2>&1 || true
    sleep 20   # let the relayer drain the warm-up payments
  fi
  psql_su -c "SELECT pg_stat_statements_reset()" >/dev/null
  psql_su -c "SELECT pg_stat_reset()" >/dev/null
  stats="$out/W3-$label-$s-docker-stats.txt"; : > "$stats"
  ( while true; do docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}' | grep qasidpay >> "$stats"; echo "--" >> "$stats"; sleep 2; done ) &
  sp=$!
  echo "== $label / $s"
  bin/bench "$s" ${K6_ARGS:-} || true
  kill $sp 2>/dev/null || true; wait $sp 2>/dev/null || true
  cp "bench/results/$s.txt" "$out/W3-$label-$s.txt"; cp "bench/results/$s.json" "$out/W3-$label-$s.json"
  psql_su -c "\\pset pager off" -c "SELECT calls, round(total_exec_time::numeric,1) AS total_ms, round(mean_exec_time::numeric,3) AS mean_ms,
      round(max_exec_time::numeric,1) AS max_ms, rows, shared_blks_hit AS hit, shared_blks_read AS read,
      left(regexp_replace(query, '\\s+', ' ', 'g'), 220) AS query
    FROM pg_stat_statements ORDER BY total_exec_time DESC LIMIT 25" > "$out/W3-$label-$s-top-queries.txt"
  psql_su -c "\\pset pager off" -c "SELECT relname, seq_scan, seq_tup_read, idx_scan, n_tup_ins, n_tup_upd, n_tup_hot_upd FROM pg_stat_user_tables ORDER BY seq_tup_read DESC LIMIT 15" >> "$out/W3-$label-$s-top-queries.txt"
  docker compose logs --since 3m db 2>&1 | grep -E "still waiting|deadlock|duration:" | head -40 > "$out/W3-$label-$s-pglog.txt" || true
done
web_up 50
