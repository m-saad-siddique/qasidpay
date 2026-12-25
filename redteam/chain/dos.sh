#!/usr/bin/env bash
# W8 drill #10 - zero-gas spam: does settlement finality degrade?
#   bin/dlock redteam/chain/dos.sh   -> docs/evidence/W8-chain-dos.txt
#   0. baseline: 20 payments, receipt finality
#   1. flood from 5000 DISALLOWED accounts (fresh keys)      -> refused at the RPC edge, finality unchanged
#   2. an ALLOWLISTED non-operator account (a "partner")    -> writes to our contracts revert NotOperator;
#      then floods 20000 zero-gas txs while 20 payments settle -> operator is a priority sender
#   3. partner removed from the allowlist (hot reload)      -> its next tx is refused
source "$(dirname "$0")/lib.sh"
drill_init dos
start_watch dos
flood() { docker compose --profile redteam run --rm -q -e FLOOD_KEY="$1" -e FLOOD_N="$2" -e FLOOD_TO="${3:-0x4444444444444444444444444444444444444444}" -e FLOOD_DATA="${4:-0x}" redteam-chain chain/flood.rb "$5" 2>&1 | grep '^{' | tail -1; }
fin() { echo "$1" | grep -oE '"payments":[0-9]+|"receipts":\{[^}]*\}|"finality_ms":(\{[^}]*\}|null)' | tr '\n' ' '; }
ids=$(pay 20); s=$(wait_final "$ids" 20 90); log "0. baseline 20 payments: $(fin "$s")"

log "1. flood: 5000 txs from 5000 fresh (disallowed) keys"
( flood fresh 5000 "" "" disallowed > /tmp/w8-flood1.json ) &
sleep 2; ids=$(pay 20); wait
s=$(wait_final "$ids" 20 90)
log "   flood: $(cat /tmp/w8-flood1.json)"
log "   20 payments during the flood: $(fin "$s")  $(blocks_in 5)"

PARTNER=$(openssl rand -hex 32)
PADDR=$(docker compose --profile redteam run --rm -q -e K="$PARTNER" --entrypoint ruby redteam-chain -e 'require "/redteam/lib/rt_chain"; puts Chain::Key.new(ENV["K"]).address' 2>/dev/null | tail -1)
log "2. partner account $PADDR added to the allowlist: $(redteam/chain/perm.sh add "$PADDR" | tail -1)"
ANCHOR=$(python3 -c "import json;print(json.load(open('redteam/tmp/chain.pre.json'))['contracts']['LedgerAnchor'])" 2>/dev/null)
DATA=$(docker compose --profile redteam run --rm -q --entrypoint ruby redteam-chain -e 'require "/redteam/lib/rt_chain"; puts RT::Eth.data("LedgerAnchor", :anchor, 0, 10**9, "0x"+"66"*32, RT::Eth::ZERO32, RT::Eth::ZERO32, 1, 1)' 2>/dev/null | tail -1)
r=$(flood "$PARTNER" 1 "$ANCHOR" "$DATA" partner-anchor); log "   allowlisted non-operator calls LedgerAnchor.anchor: $r"
sleep 4
log "   receipt status of that tx (0x0 = reverted by Operated.onlyOperator): $(docker compose --profile redteam run --rm -q -e K="$PARTNER" --entrypoint ruby redteam-chain -e 'require "/redteam/lib/rt_chain"; k=Chain::Key.new(ENV["K"]); n=RT::Eth.result(RT::Eth::NODES[0],"eth_getTransactionCount",k.address,"latest"); puts "mined nonce count #{n.to_i(16)}"' 2>/dev/null | tail -1)"
log "   flood: 20000 zero-gas txs from the allowlisted partner"
( flood "$PARTNER" 20000 "" "" allowed > /tmp/w8-flood2.json ) &
sleep 5; ids=$(pay 20); wait
s=$(wait_final "$ids" 20 120)
log "   flood: $(cat /tmp/w8-flood2.json)"
log "   20 payments during the flood: $(fin "$s")  $(blocks_in 5)"
log "   txpool now: $(rpcw chain-node-1 txpool_besuStatistics)"
log "3. partner removed from the allowlist: $(redteam/chain/perm.sh remove "$PADDR" | tail -1)"
r=$(flood "$PARTNER" 1 "" "" partner-after); log "   partner's next tx: $r"
for _ in $(seq 1 24); do c=$(rpcw chain-node-1 txpool_besuStatistics | grep -o '"localCount":[0-9]*\|"remoteCount":[0-9]*' | cut -d: -f2 | paste -sd+ - | bc); [[ ${c:-1} -eq 0 ]] && break; sleep 5; done
log "   pool after <=2 min: $(rpcw chain-node-1 txpool_besuStatistics); partner mined nonce $(rpcw chain-node-1 eth_getTransactionCount "[\"$PADDR\",\"latest\"]" | res) (frozen after removal: its queued txs are never mined)"
stop_watch
log "  oracle: $(oracle)"
log "done"
