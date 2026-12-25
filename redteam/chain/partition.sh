#!/usr/bin/env bash
# W8 drill #3 - network partitions on the validators' P2P network (docker network disconnect).
#   bin/dlock redteam/chain/partition.sh     -> docs/evidence/W8-chain-partition.txt (+ watch json)
# The nodes stay on chain_rpc, so the watcher keeps seeing what EACH side believes.
#   A. 1 node cut off (3 | 1): the majority keeps finalizing, the isolated node stalls, never forks.
#   B. "2+2" split: Docker cannot give two halves the same subnet, so validators 3 and 4 are cut off
#      individually (2 | 1 | 1) - the same safety question: no side has quorum (3) -> everything halts.
#   C. heal -> the stalled nodes catch up to the ONE history; no conflicting finalized block anywhere.
source "$(dirname "$0")/lib.sh"
drill_init partition
start_watch partition
sleep 3
log "phase A: disconnect validator 4 from the P2P network (3 | 1)"
docker network disconnect "$NET_CHAIN" "$(node_ctr 4)"
sleep 3; log "  $(blocks_in 10)  heads $(heads)  peers $(peers)"
ids=$(pay 3); log "  3 payments with 3 | 1 -> $(wait_final "$ids" 3 60)"
log "  isolated validator 4 head $(headn 4) vs majority $(headn 1)"
log "heal A"
docker network connect --ip 10.77.0.14 "$NET_CHAIN" "$(node_ctr 4)"
t0=$SECONDS
for _ in $(seq 1 120); do [[ $(peersn 4) == 3 && $(headn 4) == $(headn 1) ]] && break; sleep 1; done
log "  validator 4 re-peered + caught up in $((SECONDS - t0))s: heads $(heads) peers $(peers)"

log "phase B: split - validators 3 and 4 cut off (1+2 | 3 | 4), no side has quorum"
docker network disconnect "$NET_CHAIN" "$(node_ctr 3)"
docker network disconnect "$NET_CHAIN" "$(node_ctr 4)"
sleep 4; log "  $(blocks_in 12)   <- expected +0 on every side; heads $(heads) peers $(peers)"
idsb=$(pay 3); sleep 3; log "  3 payments during the split -> $(status "$idsb")"
log "heal B"
t0=$SECONDS
docker network connect --ip 10.77.0.13 "$NET_CHAIN" "$(node_ctr 3)"
docker network connect --ip 10.77.0.14 "$NET_CHAIN" "$(node_ctr 4)"
h0=$(maxhead)
for _ in $(seq 1 240); do h=$(maxhead); [[ -n $h && $h -gt $h0 ]] && break; sleep 1; done
log "  finalizing again after $((SECONDS - t0))s"
log "  catch-up: $(wait_final "$ids,$idsb" 6 180)"
wait_chain_ok 300; log "  peers $(peers) heads $(heads)"
stop_watch
log "  oracle: $(oracle)"
log "done"
