#!/usr/bin/env bash
# W8 drill #12 - instant settlement under load: 40 / 100 / 130 payments/s, then 100/s with a
# validator SIGKILLed mid-run (and restarted). Finality p50/p95/p99 (payment succeeded -> receipt
# in a final QBFT block), zero duplicates, zero losses.
#   bin/dlock redteam/chain/load.sh [rates...]    -> docs/evidence/W8-chain-load-*.json/.txt
# Host-load rule: latency numbers count only when the 1-min load < 6 at the start; otherwise the
# run is labelled busy-host (still valid for correctness) and the load is recorded.
source "$(dirname "$0")/lib.sh"
drill_init load
RATES=${*:-40 100 130}
DUR=${DUR:-60s}
docker compose exec -T web sh -c 'f=/tmp/w8fx-$$.rb; cat > "$f" && bin/rails runner "$f"' < bench/w8_chain_fixtures.rb 2>/dev/null | grep '^{' > bench/w8_chain_fixtures.json
log "fixtures: $(python3 -c "import json;d=json.load(open('bench/w8_chain_fixtures.json'));print(len(d['api_keys']),'api keys,',len(d['tokens']),'customers')")"
drain() {  # wait until no queued/sent legs and no open txs (max 240 s)
  for _ in $(seq 1 120); do
    o=$(docker compose exec -T web bin/rails runner 'puts [Chain::Settlement.where(status: %w[queued sent]).count, Chain::Tx.open.count, PaymentIntent.where(settlement_state: "due").count].join(" ")' 2>/dev/null | tail -1)
    [[ $o == "0 0 0" ]] && return 0; sleep 2
  done; echo "not drained: $o"
}
run() {   # name rate [outage]
  local name=$1 rate=$2 l; l=$(load1)
  local label; label=$(awk -v l="$l" 'BEGIN{print (l < 6) ? "quiet-host" : "busy-host"}')
  local since; since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  log "run $name: $rate payments/s for $DUR, host load $(sysctl -n vm.loadavg | tr -d '{}') -> $label"
  if [[ ${3:-} == outage ]]; then
    ( sleep 20; docker kill "$(node_ctr 4)" >/dev/null; echo "[$(ts)] validator 4 SIGKILLed mid-run" >> "$OUT"
      sleep 25; docker compose start chain-node-4 >/dev/null 2>&1; echo "[$(ts)] validator 4 restarted" >> "$OUT" ) &
  fi
  docker compose --profile bench run --rm -q k6 run -q -e RATE="$rate" -e DURATION="$DUR" --summary-export "/bench/results/w8_chain_$name.json" \
    /bench/w8_instant_settlement.js > "bench/results/w8_chain_$name.txt" 2>&1
  wait
  log "  k6: $(grep -E 'payments_paid|payments_failed|status_429|http_req_duration\b|iterations' "bench/results/w8_chain_$name.txt" | tr -s ' ' | tr '\n' ';' | cut -c1-400)"
  drain
  chain/bin/measure "$since" "W8-chain-load-$name" >/dev/null 2>&1
  python3 - "$EV/W8-chain-load-$name.json" "$label" "$l" <<'PY'
import json,sys; p,label,l=sys.argv[1:]; d=json.load(open(p)); d["host_label"]=label; d["host_load_1m_at_start"]=float(l); json.dump(d,open(p,"w"),indent=2)
PY
  log "  finality: $(python3 -c "import json;d=json.load(open('$EV/W8-chain-load-$name.json'));f=d['settlement_finality_ms'];print('n',f['n'],'p50',f['p50'],'p95',f['p95'],'p99',f['p99'],'max',f['max'],'| ledger p50',d['ledger_settlement_ms']['p50'],'p95',d['ledger_settlement_ms']['p95'],'| legs/tx',d['legs_per_tx'],'| dups',d['duplicates'])")"
  log "  losses/duplicates: $(docker compose exec -T -e SINCE="$since" web sh -c 'f=/tmp/w8lc-$$.rb; cat > "$f" && bin/rails runner "$f"' < redteam/chain/loss_check.rb 2>/dev/null | grep '^{' | tail -1)"
}
for r in $RATES; do run "${r}ps" "$r"; done
[[ -z ${SKIP_OUTAGE:-} ]] && { start_watch load-outage; run 100ps-outage 100 outage; wait_chain_ok 300; stop_watch; }
log "  oracle: $(oracle)"
log "done"
