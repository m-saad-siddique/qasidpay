#!/usr/bin/env bash
# W8 drill #11 - chain DB tamper on ONE validator (validator 4's data volume).
#   bin/dlock redteam/chain/tamper.sh   -> docs/evidence/W8-chain-tamper.txt (+ watch json)
#   1. stop validator 4, flip bytes inside RocksDB SST files and delete one SST, restart
#      -> it must REFUSE (checksum/corruption) or re-sync - never serve a different history
#   2. recovery procedure: wipe its data dir, start -> full sync from the 3 honest peers
#   The 3 others keep finalizing the whole time (f = 1).
source "$(dirname "$0")/lib.sh"
drill_init tamper
start_watch tamper
vol() { docker run --rm --user 0 --network none -v qasidpay_chain_data_4:/d --entrypoint bash hyperledger/besu:26.12.0 -c "$1"; }
log "before: heads $(heads); validator-4 data: $(vol 'du -sh /d | cut -f1; ls /d/database | grep -c sst') sst files"
h_before=$(headn 4)
hash_at() { rpcw "chain-node-$1" eth_getBlockByNumber "[\"0x$(printf %x "$2")\",false]" | grep -o '"hash":"0x[0-9a-f]*"' | head -1 | cut -d'"' -f4; }
ref_hash=$(hash_at 1 $((h_before - 10)))
docker compose stop chain-node-4 >/dev/null 2>&1
log "1. validator 4 stopped; tampering: $(vol 'cd /d/database; ls -S *.sst | head -3 > /tmp/t; f1=$(sed -n 1p /tmp/t); f2=$(sed -n 2p /tmp/t); f3=$(sed -n 3p /tmp/t);
   sz=$(stat -c %s $f1); for off in 4096 $((sz/2)) $((sz-8192)); do printf "\xde\xad\xbe\xef\xde\xad\xbe\xef" | dd of=$f1 bs=1 seek=$off conv=notrunc 2>/dev/null; done
   truncate -s $(( $(stat -c %s $f2) / 2 )) $f2; rm -f $f3; echo "flipped bytes in $f1, truncated $f2, deleted $f3"')"
t0=$SECONDS
docker compose start chain-node-4 >/dev/null 2>&1
sleep 45
st=$(docker inspect -f '{{.State.Status}} restarts={{.RestartCount}} health={{.State.Health.Status}}' "$(node_ctr 4)")
log "  after restart: container $st; head $(headn 4); peers $(peersn 4)"
log "  validator-4 log: $(docker logs --since 60s "$(node_ctr 4)" 2>&1 | grep -iE 'corrupt|checksum|error|exception|sst' | cut -c1-220 | sort | uniq -c | sort -rn | head -4 | tr '\n' ';')"
h4=$(headn 4)
if [[ $h4 != "-" ]]; then
  log "  validator 4 serves RPC: hash at $((h_before - 10)) = $(hash_at 4 $((h_before - 10))) vs honest $ref_hash"
fi
log "  honest majority meanwhile: $(blocks_in 10)"
ids=$(pay 3); log "  3 payments during the tamper -> $(wait_final "$ids" 3 60)"

log "2. recovery: stop, wipe validator 4's data dir, full sync from peers"
docker compose stop chain-node-4 >/dev/null 2>&1
vol 'rm -rf /d/* && chown 1000:1000 /d && ls -la /d | head -3' >/dev/null
t0=$SECONDS
docker compose start chain-node-4 >/dev/null 2>&1
target=$(headn 1)
for _ in $(seq 1 600); do h=$(headn 4); [[ $h != "-" && $h -ge $target ]] && break; sleep 2; done
log "  validator 4 re-synced to $(headn 4) (target $target) in $((SECONDS - t0))s; hash at $((h_before - 10)) = $(hash_at 4 $((h_before - 10))) (honest $ref_hash)"
wait_chain_ok 300; log "  peers $(peers) heads $(heads)"
stop_watch
log "  oracle: $(oracle)"
log "done"
