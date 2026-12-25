#!/usr/bin/env bash
# W8 drill #4 - clock skew on ONE validator (libfaketime preloaded into Besu's JVM).
#   bin/dlock redteam/chain/clock.sh   -> docs/evidence/W8-chain-clock.txt
# Validator 4 is replaced by an identical container (same key, data volume, IPs, node.sh) whose
# wall clock is shifted: +SKEW (ahead) and then -SKEW (behind). Monotonic time is NOT faked.
# libfaketime.so.1: Ubuntu 26.04 package libfaketime (arm64), copied from the besu image's own apt.
source "$(dirname "$0")/lib.sh"
drill_init clock
start_watch clock
SKEW=${SKEW:-90}
skewed() {  # $1 = faketime offset e.g. +90s
  docker rm -f w8-skew >/dev/null 2>&1
  docker create --name w8-skew --network "$NET_CHAIN" --ip 10.77.0.14 --user 1000:1000 --memory 896m --cpus 1 \
    -e BESU_OPTS="-Xms128m -Xmx384m -XX:+UseG1GC" -e LD_PRELOAD=/ft/libfaketime.so.1 -e FAKETIME="$1" \
    -e FAKETIME_DONT_FAKE_MONOTONIC=1 -e FAKETIME_NO_CACHE=1 \
    -v "$ROOT/chain/scripts:/chain/scripts:ro" -v qasidpay_chain_config:/chain/config:ro -v qasidpay_chain_data_4:/data \
    -v "$ROOT/redteam/chain/faketime:/ft:ro" --entrypoint /chain/scripts/node.sh hyperledger/besu:26.12.0 4 >/dev/null
  docker network connect --ip 10.78.0.14 "$NET_RPC" w8-skew
  docker start w8-skew >/dev/null
}
node4_time() { docker exec w8-skew bash -c 'date -u +%H:%M:%S' 2>/dev/null; }
ts_of() { local t; t=$(rpcw "chain-node-$1" eth_getBlockByNumber '["latest",false]' | grep -o '"timestamp":"0x[0-9a-f]*"' | cut -d'"' -f4); [[ -n $t ]] && date -u -r $((t)) +%H:%M:%S; }
docker compose stop chain-node-4 >/dev/null 2>&1
for off in "+${SKEW}s" "-${SKEW}s"; do
  log "phase: validator 4 clock $off (host now $(date -u +%H:%M:%S))"
  skewed "$off"
  for _ in $(seq 1 90); do [[ $(headn 4) != "-" ]] && break; sleep 2; done
  sleep 25
  log "  validator 4 believes it is $(node4_time); latest block timestamp on node1 $(ts_of 1), node4 $(ts_of 4)"
  log "  $(blocks_in 20)   heads $(heads)  peers $(peers)"
  ids=$(pay 3); log "  3 payments -> $(wait_final "$ids" 3 60)"
  log "  proposer stats: $(rpcw chain-node-1 qbft_getSignerMetrics | grep -o '"proposedBlockCount":"0x[0-9a-f]*"' | cut -d'"' -f4 | tr '\n' ' ')"
  log "  validator-4 log: $(docker logs --since 60s w8-skew 2>&1 | grep -iE 'timestamp|future|invalid|round' | cut -c1-200 | sort | uniq -c | sort -rn | head -3 | tr '\n' ';')"
  log "  honest validators' view: $(docker logs --since 60s "$(node_ctr 1)" 2>&1 | grep -iE 'timestamp|future|invalid' | cut -c40-200 | sort | uniq -c | sort -rn | head -3 | tr '\n' ';')"
done
docker rm -f w8-skew >/dev/null 2>&1
docker compose start chain-node-4 >/dev/null 2>&1
wait_chain_ok 300; log "real validator 4 back (true clock): peers $(peers) heads $(heads)"
stop_watch
log "  oracle: $(oracle)"
log "done"
