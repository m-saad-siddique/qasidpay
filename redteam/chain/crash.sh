#!/usr/bin/env bash
# W8 drill #1 - validator crashes: 1, 2 and 3 of 4 validators killed (SIGKILL, not a clean stop).
#   bin/dlock redteam/chain/crash.sh        -> docs/evidence/W8-chain-crash.txt (+ W8-chain-watch-crash.json)
# Expected (QBFT, n=4, quorum 3, f=1): 1 down -> keeps finalizing; 2 or 3 down -> halts (safety over
# liveness); the ledger keeps settling instantly, receipts queue; restart -> catch-up, 0 duplicates.
source "$(dirname "$0")/lib.sh"
drill_init crash
start_watch crash
sleep 3
log "phase 0: all up. $(blocks_in 5)"
ids=$(pay 5); log "  5 payments -> $(wait_final "$ids" 5 60)"

log "phase 1: SIGKILL validator 4 (1 of 4 down)"
docker kill "$(node_ctr 4)" >/dev/null
sleep 2; log "  $(blocks_in 10)  heads $(heads)"
ids1=$(pay 5); log "  5 payments while 1 down -> $(wait_final "$ids1" 5 60)"

log "phase 2: SIGKILL validator 3 too (2 of 4 down -> no quorum)"
docker kill "$(node_ctr 3)" >/dev/null
sleep 4; log "  $(blocks_in 10)   <- expected +0 (halt)"
ids2=$(pay 5); sleep 3; log "  5 payments while halted -> $(status "$ids2")"

log "phase 3: SIGKILL validator 2 too (3 of 4 down)"
docker kill "$(node_ctr 2)" >/dev/null
sleep 3; log "  $(blocks_in 8)   <- expected +0; heads $(heads)"
ids3=$(pay 5); sleep 3; log "  5 payments with 1 of 4 alive -> $(status "$ids3")"
log "  relayer health: $(docker inspect -f '{{.State.Health.Status}}' qasidpay-chain-relayer-1); open txs/legs queue up (ledger never waits)"

log "phase 4: restart validators 2, 3, 4"
t0=$(date +%s)
docker compose start chain-node-2 chain-node-3 chain-node-4 >/dev/null 2>&1
h0=$(maxhead)
for _ in $(seq 1 240); do h=$(maxhead); [[ -n $h && -n $h0 && $h -gt $h0 ]] && break; sleep 1; done
log "  first new block after $(( $(date +%s) - t0 ))s (QBFT round-change backoff); heads $(heads)"
all="$ids,$ids1,$ids2,$ids3"
log "  catch-up: $(wait_final "$all" 20 180)"
log "  recovery (restart -> all 20 receipts final): $(( $(date +%s) - t0 ))s"
wait_chain_ok 300; log "  peers $(peers)  heads $(heads)"
log "  oracle: $(oracle)"
log "done"
