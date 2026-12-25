#!/usr/bin/env bash
# Post-rotation verification (appends to W8-chain-keyrot.txt): payments settle and get receipts
# signed by the NEW operator, the old key is not in any allowlist, oracle OK.
#   bin/dlock redteam/chain/keyrot-after.sh
source "$(dirname "$0")/lib.sh"
OUT=$EV/W8-chain-keyrot.txt
log "== post-rotation verification   host load $(sysctl -n vm.loadavg | tr -d '{}')"
ids=$(pay 5); log "after: 5 payments -> $(wait_final "$ids" 5 180)"
log "  signers of the last 20 confirmed chain txs: $(docker compose exec -T web bin/rails runner 'puts Chain::Tx.where(status: "confirmed").order(id: :desc).limit(20).pluck(:from_address).tally.to_json' 2>/dev/null | tail -1)"
log "  relayer: $(docker compose logs --since 60m chain-relayer 2>&1 | grep -o 'ready: operator 0x[0-9a-f]*' | tail -1)"
log "  allowlist on every node: $(for n in 1 2 3 4; do redteam/chain/admin-rpc.sh $n perm_getAccountsAllowlist | grep -o '\[.*\]'; done | sort -u | tr '\n' ' ')"
log "  oracle: $(oracle)"
