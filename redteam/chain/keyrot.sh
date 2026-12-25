#!/usr/bin/env bash
# W8 drill #5 - relayer key compromise response: rotate the operator key, prove the old one is dead.
#   bin/dlock redteam/chain/keyrot.sh   -> docs/evidence/W8-chain-keyrot.txt
# (Attacks with a FRESH key and an allowlisted non-operator key: bin/redteam chain ch-key-*,
#  redteam/chain/dos.sh phase 2, test/services/chain/w8_contracts_test.rb.)
source "$(dirname "$0")/lib.sh"
drill_init keyrot
ids=$(pay 3); log "before: 3 payments -> $(wait_final "$ids" 3 60)"
OUT=$OUT redteam/chain/rotate-operator.sh
ids2=$(pay 5); log "after: 5 payments signed by the new operator -> $(wait_final "$ids2" 5 120)"
log "  relayer: $(docker compose logs --since 5m chain-relayer 2>&1 | grep -o 'ready: operator 0x[0-9a-f]*' | tail -1)"
log "  allowlist on every node: $(for n in 1 2 3 4; do redteam/chain/admin-rpc.sh $n perm_getAccountsAllowlist | grep -o '\[.*\]'; done | sort -u | tr '\n' ' ')"
log "  oracle: $(oracle)"
log "done"
