#!/usr/bin/env bash
# W8 load: chaos DURING money traffic. k6 drives the mixed load (bench/w8_load_mixed.js, clients retry
# with the same Idempotency-Key) while we kill, in turn:
#   web (graceful restart)  web (SIGKILL)  jobs (SIGKILL)  chain-relayer (SIGKILL, 30 s down)
#   pgbouncer (SIGKILL)  validator 4 (SIGKILL, 45 s down)
# Every action is written as a mark ("<epoch_ms> <label>"); analyze.py measures client-visible errors and
# recovery per action; then the exact money oracle (no lost / doubled / ghost money, settlement backlog
# drained, chain receipts exact), LedgerVerifier test+live. An EXIT trap always restarts everything.
#   bin/dlock redteam/load/chaos.sh [rate]        -> docs/evidence/W8-load-chaos*.json/.txt
source "$(dirname "$0")/lib.sh"
name=${NAME:-chaos}
RATE=${1:-30}
GAP=${GAP:-60}
OUT=$EV/W8-load-$name.txt; : > "$OUT"
MARKS=$TMP/load-$name-marks.txt; : > "$MARKS"
SVCS="web jobs chain-relayer pgbouncer chain-node-4"
mark() { echo "$(python3 -c 'import time;print(int(time.time()*1000))') $*" >> "$MARKS"; log "MARK $*"; }
running() { [[ $(docker inspect -f '{{.State.Running}}' "qasidpay-$1-1" 2>/dev/null) == true ]]; }
health() { docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "qasidpay-$1-1" 2>/dev/null; }
wait_healthy() {   # svc timeout -> seconds until healthy (or running, for services without a healthcheck)
  local t0=$SECONDS
  while (( SECONDS - t0 < ${2:-240} )); do
    local h; h=$(health "$1"); [[ $h == healthy || ( $h == running && -z $(docker inspect -f '{{if .State.Health}}x{{end}}' "qasidpay-$1-1") ) ]] && { echo $(( SECONDS - t0 )); return 0; }
    sleep 1
  done; echo "timeout"; return 1
}
restore() {
  local rc=$?
  set +e
  log "restore: making sure $SVCS are running"
  for s in $SVCS; do running "$s" || docker compose start "$s" >/dev/null 2>&1; done
  for s in $SVCS; do running "$s" || docker compose up -d --no-deps "$s" >/dev/null 2>&1; done
  for s in $SVCS; do log "  $s: $(health "$s")"; done
  sampler_stop
  [[ -n ${K6PID:-} ]] && kill "$K6PID" 2>/dev/null
  exit $rc
}
trap restore EXIT
trap 'exit 130' INT TERM

pool="w8lchaos$(date +%H%M)"
log "== W8 chaos under load: $RATE it/s mixed money traffic, pool $pool, host load $(load3)"
log "fixtures: $(fixtures "$pool")"
lb=$(load3); since=$(date -u +%FT%TZ)
SAMPLE_S=5 sampler_start "$TMP/load-$name-samples.jsonl"
# total ~ 6 actions x (outage + GAP) + lead-in; k6 runs a bit longer than the plan
k6_run "$name" -e PROFILE=const -e RATE="$RATE" -e DUR="${DUR:-15m}" -e MAX_TRIES=8 -e TIMEOUT=10s &
K6PID=$!
sleep "$GAP"; mark "baseline-end"

# 1. web graceful restart (SIGTERM, Puma drains)
mark "web restart (graceful)"; docker compose restart web >/dev/null 2>&1
log "  web healthy after $(wait_healthy web)s"; sleep "$GAP"
# 2. web hard kill
# A real crash, not `docker kill`: Docker records `docker kill` as a MANUAL stop and never applies
# the restart policy to it (checked: unless-stopped -> exited, 0 restarts). Inside the container,
# SIGKILL every process but the init (compose `init: true`), as an OOM kill or segfault would.
crash() { docker compose exec -T "$1" sh -c 'kill -9 -1' >/dev/null 2>&1 || true; }
restarts() { docker inspect -f '{{.RestartCount}}' "qasidpay-$1-1" 2>/dev/null || echo 0; }
r0=$(restarts web)
mark "web SIGKILL"; crash web; sleep 5
[[ $(restarts web) -gt $r0 ]] && log "  web auto-restarted by its restart policy (restarts $r0 -> $(restarts web))" || { log "  web NOT auto-restarted -> docker compose start"; docker compose start web >/dev/null 2>&1; }
log "  web healthy after $(wait_healthy web)s"; sleep "$GAP"
# 3. jobs hard kill, 20 s down
mark "jobs SIGKILL (20 s down)"; docker kill qasidpay-jobs-1 >/dev/null; sleep 20
running jobs || docker compose start jobs >/dev/null 2>&1; log "  jobs up after $(wait_healthy jobs)s"; sleep "$GAP"
# 4. chain-relayer hard kill, 30 s down (settlement + receipts queue; the ledger must not wait)
mark "chain-relayer SIGKILL (30 s down)"; docker kill qasidpay-chain-relayer-1 >/dev/null; sleep 30
running chain-relayer || docker compose start chain-relayer >/dev/null 2>&1; log "  relayer healthy after $(wait_healthy chain-relayer)s"; sleep "$GAP"
# 5. pgbouncer hard kill (every web/jobs DB connection dies)
r0=$(restarts pgbouncer)
mark "pgbouncer SIGKILL"; crash pgbouncer; sleep 3
[[ $(restarts pgbouncer) -gt $r0 ]] && log "  pgbouncer auto-restarted by its restart policy" || { log "  pgbouncer NOT auto-restarted -> docker compose start"; docker compose start pgbouncer >/dev/null 2>&1; }; log "  pgbouncer healthy after $(wait_healthy pgbouncer)s"; sleep "$GAP"
# 6. one validator hard kill, 45 s down (QBFT 3 of 4 keeps finalising)
mark "validator 4 SIGKILL (45 s down)"; docker kill qasidpay-chain-node-4-1 >/dev/null; sleep 45
running chain-node-4 || docker compose start chain-node-4 >/dev/null 2>&1; log "  validator 4 healthy after $(wait_healthy chain-node-4 300)s"
mark "all restored"
wait "$K6PID"; K6PID=""
la=$(load3); sampler_stop
log "k6 done (load $lb -> $la)"
echo "{\"rate\":$RATE,\"pool\":\"$pool\",\"since\":\"$since\",\"load_before\":\"$lb\",\"load_after_k6\":\"$la\"}" > "$TMP/load-$name-meta.json"
MARKS=$MARKS analyze "$name" 10
oracle "$name"
invariants "$name"
log "done (load $(load3))"
