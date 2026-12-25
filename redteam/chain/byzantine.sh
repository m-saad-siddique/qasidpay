#!/usr/bin/env bash
# W8 drill #2 - Byzantine / rogue nodes on the validators' own P2P network.
#   bin/dlock redteam/chain/byzantine.sh     -> docs/evidence/W8-chain-byzantine.txt
#   A. rogue peer: fresh node key, real genesis, dials all 4 validators (static nodes)  -> node allowlist refuses
#   B. rogue "validator": genesis edited to list itself as a 5th validator              -> genesis/fork id mismatch
#   C. insider: validator 4's REAL key on a modified config (other chainId + extra validator), replacing
#      validator 4 -> the 3 honest validators refuse it and keep finalizing (f = 1)
source "$(dirname "$0")/lib.sh"
drill_init byzantine
start_watch byzantine
IMG=hyperledger/besu:26.12.0
rogue_rpc() {   # $1 container, $2 method : JSON-RPC inside the rogue (no curl in the image)
  docker exec "$1" bash -c 'exec 3<>/dev/tcp/127.0.0.1/8545; b="{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"'"$2"'\",\"params\":[]}"; printf "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" ${#b} "$b" >&3; timeout 3 cat <&3 | tail -1' 2>/dev/null
}
run_rogue() {  # name mode ip
  docker run -d --name "$1" --network "$NET_CHAIN" --ip "$3" --user 1000:1000 --memory 640m --cpus 1 \
    -e BESU_OPTS="-Xms96m -Xmx256m" --tmpfs /data:uid=1000,gid=1000 --tmpfs /tmp:uid=1000,gid=1000 \
    -v qasidpay_chain_config:/chain/config:ro -v "$ROOT/redteam/chain:/w:ro" \
    --entrypoint bash "$IMG" /w/rogue-node.sh "$2" "$3" >/dev/null
}
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
# Wait until the rogue's own RPC answers (JVM start on a loaded host), then give it 40 s to dial.
wait_rogue() { for _ in $(seq 1 90); do rogue_rpc "$1" eth_blockNumber | grep -q '"result"' && break; sleep 3; done; sleep 40; }
rogue_summary() {
  log "  rogue's view: peers $(rogue_rpc "$1" net_peerCount | grep -o '"result":"[^"]*"')  head $(rogue_rpc "$1" eth_blockNumber | grep -o '"result":"[^"]*"')  admin_peers $(rogue_rpc "$1" admin_peers | grep -o '"result":\[[^]]\{0,80\}')"
  log "  rogue's log (why it is refused): $(docker logs "$1" 2>&1 | grep -ioE '(disconnect|not permitted|mismatch|genesis|fork ?id|useless|subprotocol)[^|]{0,140}' | sed 's/[0-9a-f]\{40,\}/<id>/g' | sort | uniq -c | sort -rn | head -4 | tr '\n' ';')"
}

log "A. rogue peer (fresh key, real genesis) at 10.77.0.66 dials every validator"
run_rogue w8-rogue peer 10.77.0.66
wait_rogue w8-rogue
log "  rogue: $(docker logs w8-rogue 2>&1 | grep -m1 '\[rogue\]')"
rogue_summary w8-rogue
log "  validators: peers $(peers) heads $(heads)"
log "  validator-1 log about the rogue: $(docker logs --since "$since" "$(node_ctr 1)" 2>&1 | grep -iE '10\.77\.0\.66|not permitted|permission' | head -3 | tr '\n' ';')"
docker rm -f w8-rogue >/dev/null

log "B. rogue 'validator': genesis edited to make itself a 5th validator, at 10.77.0.67"
run_rogue w8-rogue genesis 10.77.0.67
wait_rogue w8-rogue
log "  rogue: $(docker logs w8-rogue 2>&1 | grep '\[rogue\]' | tail -1 | cut -c1-220)"
rogue_summary w8-rogue
log "  validators: peers $(peers) heads $(heads)  validator set: $(rpcw chain-node-1 qbft_getValidatorsByBlockNumber '["latest"]' | grep -o '0x[0-9a-f]\{40\}' | wc -l | tr -d ' ') validators"
docker rm -f w8-rogue >/dev/null

log "C. insider: validator 4's real key with a modified genesis (chainId 7999, extra validator) replaces validator 4"
docker compose stop chain-node-4 >/dev/null 2>&1
run_rogue w8-byzantine insider 10.77.0.14
wait_rogue w8-byzantine
log "  byzantine node: $(docker logs w8-byzantine 2>&1 | grep '\[rogue\]' | tail -1 | cut -c1-200)"
rogue_summary w8-byzantine
log "  honest validators: $(blocks_in 10)  peers $(peers | cut -d' ' -f1-3)"
ids=$(pay 3); log "  3 payments with a Byzantine 4th validator -> $(wait_final "$ids" 3 60)"
docker rm -f w8-byzantine >/dev/null
docker compose start chain-node-4 >/dev/null 2>&1
wait_chain_ok 300; log "  real validator 4 back: peers $(peers) heads $(heads)"
stop_watch
log "  oracle: $(oracle)"
log "done"
