#!/usr/bin/env bash
# Shared helpers for the W8 load drills (host-side). Source it. Never call bin/dlock in here:
# the drill scripts are started under bin/dlock and lockf is not re-entrant.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT"
EV=docs/evidence
TMP=redteam/tmp
mkdir -p "$TMP"
ts() { date -u +%H:%M:%S; }
log() { echo "[$(ts)] $*" | tee -a "$OUT"; }
load3() { sysctl -n vm.loadavg | tr -d '{}' | awk '{print $1" "$2" "$3}'; }
load1() { sysctl -n vm.loadavg | tr -d '{}' | awk '{print $1}'; }
psql_su() { docker compose exec -T db psql -X -q -At -U qasidpay -d "${PGDB:-qasidpay_production}" "$@" 2>/dev/null; }
runner() {   # ruby file inside web; extra args = docker exec flags
  local f=$1; shift
  docker compose exec -T "$@" web sh -c 'f=/tmp/w8l-$$-$(date +%s%N).rb; cat > "$f" && bin/rails runner "$f"; rc=$?; rm -f "$f"; exit $rc' < "$f" 2>/dev/null | grep '^[{[]' | tail -1
}

# Fresh customer pool (30-day-old, funded) + instant-merchant API keys -> bench/w8_load_fixtures.json
fixtures() {   # $1 = pool prefix
  docker compose exec -T -e BENCH_PREFIX="$1" -e BENCH_USERS="${POOL:-1000}" web sh -c 'f=/tmp/w8lf-$$.rb; cat > "$f" && bin/rails runner "$f"; rm -f "$f"' < bench/fixtures.rb >/dev/null 2>&1
  docker compose exec -T -e BENCH_PREFIX="$1" -e W8_USERS="${POOL:-1000}" web sh -c 'f=/tmp/w8lf-$$.rb; cat > "$f" && bin/rails runner "$f"; rm -f "$f"' < bench/w8_load_fixtures.rb 2>/dev/null | grep '^{' > bench/w8_load_fixtures.json
  python3 -c "import json;d=json.load(open('bench/w8_load_fixtures.json'));print(len(d['tokens']),'customers,',len(d['api_keys']),'instant-merchant keys')"
}

# One sample every $SAMPLE_S s -> JSONL: host load, container CPU/mem, DB connections, backlog.
SQL_SAMPLE="SELECT json_build_object(
  'db_conns', (SELECT count(*) FROM pg_stat_activity WHERE datname IS NOT NULL),
  'db_active', (SELECT count(*) FROM pg_stat_activity WHERE state = 'active'),
  'db_idle_in_tx', (SELECT count(*) FROM pg_stat_activity WHERE state LIKE 'idle in transaction%'),
  'db_lock_waits', (SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'),
  'pgbouncer_server_conns', (SELECT count(*) FROM pg_stat_activity WHERE client_addr IN (SELECT client_addr FROM pg_stat_activity WHERE usename = 'qasidpay_pgbouncer')),
  'pgbouncer_server_active', (SELECT count(*) FROM pg_stat_activity WHERE state <> 'idle' AND client_addr IN (SELECT client_addr FROM pg_stat_activity WHERE usename = 'qasidpay_pgbouncer')),
  'pi_due', (SELECT count(*) FROM payment_intents WHERE settlement_state = 'due'),
  'legs_open', (SELECT count(*) FROM chain_settlements WHERE status IN ('queued','sent')),
  'txs_open', (SELECT count(*) FROM chain_txs WHERE status NOT IN ('confirmed','failed','abandoned')),
  'events_unswept', (SELECT count(*) FROM events WHERE fanned_out_at IS NULL),
  'webhooks_pending', (SELECT count(*) FROM webhook_deliveries WHERE status = 'pending'),
  'deadlocks', (SELECT deadlocks FROM pg_stat_database WHERE datname = 'qasidpay_production'))"
sampler_start() {   # $1 = jsonl file
  local f=$1; : > "$f"
  rm -f "$TMP/sampler.stop"
  ( while [ ! -f "$TMP/sampler.stop" ]; do
      local t l st db q
      t=$(date +%s); l=$(load1)
      st=$(docker stats --no-stream --format '{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}' qasidpay-web-1 qasidpay-jobs-1 qasidpay-db-1 qasidpay-chain-relayer-1 qasidpay-pgbouncer-1 2>/dev/null | tr '\n' ';')
      db=$(psql_su -c "$SQL_SAMPLE" | tail -1); [ -n "$db" ] || db='{}'
      q=$(PGDB=qasidpay_production_queue psql_su -c "SELECT count(*) FROM solid_queue_ready_executions" | tail -1); [ -n "$q" ] || q=null
      echo "{\"t\":$t,\"load1\":$l,\"stats\":\"$st\",\"db\":$db,\"jobs_ready\":$q}" >> "$f"
      sleep "${SAMPLE_S:-10}"
    done ) &
  SAMPLER=$!
}
sampler_stop() { touch "$TMP/sampler.stop"; [ -n "${SAMPLER:-}" ] && wait "$SAMPLER" 2>/dev/null; SAMPLER=""; }

k6_run() {   # $1 = run name; rest = -e args. Log -> $TMP/load-<name>.log
  local name=$1; shift
  docker compose --profile bench run --rm -q k6 run -q --log-format raw -e RUN="$name" "$@" \
    --summary-export "/bench/results/w8_load_$name.json" /bench/w8_load_mixed.js > "$TMP/load-$name.log" 2>&1
}

# Exact money oracle for a run (acks from the k6 log) -> $EV/W8-load-<name>-oracle.json
oracle() {   # $1 = run name
  local name=$1; local acks=$TMP/load-$1.acks
  grep '^W8L A ' "$TMP/load-$name.log" | cut -d' ' -f3- > "$acks"
  { echo "ACK_LINES = <<~'W8ACKS'"; cat "$acks"; echo "W8ACKS"; cat redteam/checks/load_oracle.rb; } > "$TMP/load-$name.oracle.rb"
  runner "$TMP/load-$name.oracle.rb" -e RUN="$name" -e DRAIN_S="${DRAIN_S:-420}" > "$EV/W8-load-$name-oracle.json"
  python3 -c "import json;d=json.load(open('$EV/W8-load-$name-oracle.json'));print('oracle', 'OK' if d.get('ok') else 'FAIL', d.get('checks'), 'acked', d.get('client_acked'), 'lost', d.get('lost'), 'orphans', d.get('orphans_or_double_posts'), 'unacked commits', {k:v for k,v in d.get('unacknowledged_commits',{}).items() if k!='note'}, 'drain', d.get('drain'))" 2>&1 | tee -a "$OUT"
}
invariants() {   # $1 = run name  -> LedgerVerifier test+live, duplicates, negatives, unbalanced
  runner redteam/checks/invariants.rb > "$EV/W8-load-$1-invariants.json"
  python3 -c "import json;d=json.load(open('$EV/W8-load-$1-invariants.json'));print('invariants', 'OK' if d.get('ok') else 'BROKEN', 'test', d['test']['ok'], 'live', d['live']['ok'], {k: d[k] for k in ('duplicate_references','negative_wallets','unbalanced_entries')})" 2>&1 | tee -a "$OUT"
}
analyze() {   # $1 = run name [$2 = window seconds] -> $EV/W8-load-<name>.json
  python3 redteam/load/analyze.py "$1" "${2:-60}" "${MARKS:-}" | tee -a "$OUT"
}
