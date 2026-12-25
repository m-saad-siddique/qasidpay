#!/usr/bin/env bash
# W3: CPU milliseconds each container spends per hot-merchant payment (create + confirm +
# instant settlement + chain receipt + webhook + notification). Uses each container's
# cgroup CPU counter, so it measures work done, not wall time (robust to a busy host).
#   bin/dlock script/perf/cpu_per_payment.sh [RATE]  (30 s)   (web must allow the bench key: THROTTLE 1000)
cd "$(dirname "$0")/../.."
rate=${1:-50}; dur=30s
names="web db jobs chain-relayer pgbouncer redis caddy chain-node-1 chain-node-2 chain-node-3 chain-node-4"
usage() { for n in $names; do printf "%s %s\n" "$n" "$(docker compose exec -T "$n" cat /sys/fs/cgroup/cpu.stat 2>/dev/null | awk '/usage_usec/{print $2}')"; done; }
# the bench API key creates 150+ intents/s: raise ITS per-key limit for the run (as the hot-merchant bench does)
# LEGACY=1: A/B against the pre-outbox path (one job per event + two per notification)
export OUTBOX_LEGACY_JOBS=${LEGACY:-0}
THROTTLE_API_PER_SECOND=1000 THROTTLE_API_PER_MINUTE=60000 docker compose up -d --no-deps web jobs chain-relayer >/dev/null 2>&1
until docker compose ps web --format '{{.Status}}' | grep -q "(healthy)"; do sleep 2; done
docker compose exec -T web sh -c 'cat > /tmp/f.rb && bin/rails runner /tmp/f.rb' < bench/fixtures.rb 2>/dev/null | tail -1 > bench/fixtures.json
docker compose --profile bench run --rm -q k6 run -q -e RATE=40 /bench/hot_merchant_after.js >/dev/null 2>&1   # warm-up
sleep 15
usage > /tmp/w3_cpu_a
docker compose --profile bench run --rm -q k6 run -e RATE="$rate" --summary-export /bench/results/w3_cpu.json /bench/hot_merchant_after.js > /tmp/w3_cpu_k6.txt 2>&1
sleep 10   # let settlement, chain receipts, webhooks and notifications finish
usage > /tmp/w3_cpu_b
paid=$(python3 -c "import json; m=json.load(open('bench/results/w3_cpu.json'))['metrics']; print(int(m['checks']['passes']))")
echo "payments: $paid  (rate $rate/s for $dur)  OUTBOX_LEGACY_JOBS=$OUTBOX_LEGACY_JOBS  host load: $(sysctl -n vm.loadavg 2>/dev/null)"
echo "jobs enqueued during the run: $(docker compose exec -T db psql -X -A -t -U qasidpay -d qasidpay_production_queue -c "select count(*) from solid_queue_jobs where created_at > now() - interval '45 seconds'")"
grep -E "http_req_duration|http_req_failed|dropped" /tmp/w3_cpu_k6.txt | head -4
join /tmp/w3_cpu_a /tmp/w3_cpu_b | awk -v p="$paid" '{d=($3-$2)/1000; t+=d; printf "%-14s %8.0f ms total  %6.2f ms/payment\n", $1, d, d/p} END{printf "%-14s %8.0f ms total  %6.2f ms/payment\n", "ALL", t, t/p}'
OUTBOX_LEGACY_JOBS=0 THROTTLE_API_PER_SECOND=50 THROTTLE_API_PER_MINUTE=1500 docker compose up -d --no-deps web jobs chain-relayer >/dev/null 2>&1   # production config again
