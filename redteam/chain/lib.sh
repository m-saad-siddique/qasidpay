#!/usr/bin/env bash
# Shared helpers for the W8 chain drills (host-side bash). Source it, then call `drill_init <name>`.
#   * every drill runs under bin/dlock (other agents' ci/bench never overlap a chain outage)
#   * an EXIT trap ALWAYS restores 4 healthy validators + the relayer (network reconnect, start,
#     remove temporary rogue containers), even when the drill fails half-way
#   * a reorg watcher (redteam/chain/watch.rb) records the hash at every height on every node
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT"
EV=docs/evidence
NET_CHAIN=qasidpay_chain
NET_RPC=qasidpay_chain_rpc
node_ctr() { echo "qasidpay-chain-node-$1-1"; }

ts() { date -u +%H:%M:%S; }
log() { echo "[$(ts)] $*" | tee -a "$OUT"; }
load1() { sysctl -n vm.loadavg | tr -d '{}' | awk '{print $1}'; }

# JSON-RPC from inside web (web is on chain_rpc). $1 node service, $2 method, $3 params JSON
# RPC probe from inside the stack: web if it is running, else the relayer (both on chain_rpc).
rpc_box() {
  local s; for s in web chain-relayer jobs; do
    [[ $(docker inspect -f '{{.State.Running}}' "qasidpay-$s-1" 2>/dev/null) == true ]] && { echo "$s"; return; }
  done; echo web
}
rpcw() {
  docker compose exec -T "$(rpc_box)" curl -s -m "${RPC_TIMEOUT:-3}" -XPOST -H 'Content-Type: application/json' \
    --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":${3:-[]}}" "http://$1:8545" 2>/dev/null
}
res() { sed -nE 's/.*"result":"?([^",}]*)"?.*/\1/p'; }
headn() { local h; h=$(rpcw "chain-node-$1" eth_blockNumber | res); [[ $h == 0x* ]] && printf '%d' "$h" || echo "-"; }
peersn() { local p; p=$(rpcw "chain-node-$1" net_peerCount | res); [[ $p == 0x* ]] && printf '%d' "$p" || echo "-"; }
heads() { local out=""; for n in 1 2 3 4; do out+="$(headn $n) "; done; echo "${out% }"; }
peers() { local out=""; for n in 1 2 3 4; do out+="$(peersn $n) "; done; echo "${out% }"; }
maxhead() { heads | tr ' ' '\n' | grep -v -- - | sort -n | tail -1; }
blocks_in() { local a b; a=$(maxhead); sleep "$1"; b=$(maxhead); echo "head ${a:--} -> ${b:--} (+$(( ${b:-0} - ${a:-0} )) blocks in ${1}s)"; }

runner() {   # run a ruby file inside web; extra args are docker exec flags (e.g. -e N=5)
  local f=$1; shift
  docker compose exec -T "$@" web sh -c 'f=/tmp/w8c-$$-$(date +%s%N).rb; cat > "$f" && bin/rails runner "$f"; rc=$?; rm -f "$f"; exit $rc' < "$f" 2>/dev/null | grep '^[{[]\|^pi_' | tail -1
}
pay() { runner chain/scripts/pay.rb -e N="$1"; }
status() { runner chain/scripts/status.rb -e IDS="$1"; }
wait_final() {   # ids count timeout
  local s
  for _ in $(seq 1 "${3:-90}"); do s=$(status "$1"); echo "$s" | grep -q '"receipts":{"confirmed":'"$2"'}' && { echo "$s"; return 0; }; sleep 1; done
  echo "$s"; return 1
}
oracle() { runner redteam/checks/chain.rb; }

healthy() { [[ $(docker inspect -f '{{.State.Health.Status}}' "$(node_ctr "$1")" 2>/dev/null) == healthy ]]; }

# Wait until all 4 validators answer, have 3 peers and the head moves; relayer up.
wait_chain_ok() {
  local t0=$SECONDS
  while (( SECONDS - t0 < ${1:-300} )); do
    local p; p=$(peers)
    if [[ $p == "3 3 3 3" ]]; then
      local a b; a=$(maxhead); sleep 2; b=$(maxhead)
      [[ -n $a && -n $b && $b -gt $a ]] && return 0
    fi
    sleep 2
  done
  return 1
}

start_watch() {
  WATCH=$1
  rm -f "redteam/tmp/watch-$WATCH.stop"
  docker rm -f "w8-watch-$WATCH" >/dev/null 2>&1
  docker compose --profile redteam run -d --rm --name "w8-watch-$WATCH" redteam-chain chain/watch.rb "$WATCH" >/dev/null 2>&1
}
stop_watch() {
  [[ -z ${WATCH:-} ]] && return
  touch "redteam/tmp/watch-$WATCH.stop"
  for _ in $(seq 1 120); do docker ps -q -f "name=w8-watch-$WATCH" | grep -q . || break; sleep 1; done
  docker rm -f "w8-watch-$WATCH" >/dev/null 2>&1
  [[ -f $EV/W8-chain-watch-$WATCH.json ]] && log "reorg watch: $(python3 -c "import json;d=json.load(open('$EV/W8-chain-watch-$WATCH.json'));print(d['verdict'],'heights',d['heights'],'observed',d['heights_observed'],'conflicts',d['conflicting_heights'])")"
  WATCH=""
}

# The safety net: put everything back the way it was.
restore_chain() {
  local rc=$?
  set +e
  log "restore: reconnecting networks, starting validators + relayer"
  for n in 1 2 3 4; do
    docker rm -f "w8-rogue-$n" "w8-byz-$n" "w8-skew-$n" >/dev/null 2>&1
  done
  docker rm -f w8-rogue w8-byzantine w8-skew >/dev/null 2>&1
  for n in 1 2 3 4; do
    local c; c=$(node_ctr $n)
    docker inspect -f '{{json .NetworkSettings.Networks}}' "$c" 2>/dev/null | grep -q "\"$NET_CHAIN\"" ||
      docker network connect --ip "10.77.0.1$n" "$NET_CHAIN" "$c" >/dev/null 2>&1
    docker inspect -f '{{json .NetworkSettings.Networks}}' "$c" 2>/dev/null | grep -q "\"$NET_RPC\"" ||
      docker network connect --ip "10.78.0.1$n" "$NET_RPC" "$c" >/dev/null 2>&1
  done
  docker compose up -d --no-deps chain-node-1 chain-node-2 chain-node-3 chain-node-4 chain-relayer >/dev/null 2>&1
  if wait_chain_ok 420; then log "restore: 4 validators healthy, peers $(peers), heads $(heads)"; else log "restore: WARNING chain not healthy yet: peers $(peers) heads $(heads)"; fi
  stop_watch
  # never leave a drill container behind (watchers, rogue/skew/byzantine nodes)
  docker ps -aq --filter "name=^w8-" | xargs -r docker rm -f >/dev/null 2>&1
  exit $rc
}

drill_init() {
  NAME=$1
  OUT=$EV/W8-chain-$NAME.txt
  : > "$OUT"
  trap restore_chain EXIT
  trap 'exit 130' INT TERM
  log "== W8 chain drill: $NAME   host load $(sysctl -n vm.loadavg | tr -d '{}')"
  log "start: heads $(heads)  peers $(peers)"
}
