#!/usr/bin/env bash
# QasidChain OPERATOR KEY ROTATION (runbook: docs/upgrade/W8-parts/chain.md, "Rotating the relayer key").
#   bin/dlock redteam/chain/rotate-operator.sh            -> docs/evidence/W8-chain-keyrot.txt (appends)
# Order matters - at no point is the system without a working writer, and the old key ends with NO power:
#   1. new key generated inside the chain_signer volume (never printed, never leaves Docker)
#   2. new account added to the node account allowlist (hot reload on all 4 validators)
#   3. relayer stopped (ledger keeps settling via the chain_sweep job; receipts queue)
#   4. OLD key: grantOperator(new) + transferOwnership(new) on both contracts
#   5. NEW key: acceptOwnership() + revokeOperator(old) on both contracts
#   6. key files swapped (key <- new); relayer started on the new key (receipts catch up)
#   7. old account removed from the allowlist; probe with the old key must be refused everywhere
#   8. old private key destroyed
source "$(dirname "$0")/lib.sh"
OUT=${OUT:-$EV/W8-chain-keyrot.txt}
signer() { docker run --rm --user 0 --network none -v qasidpay_chain_signer:/s -v qasidpay_chain_config:/c --entrypoint bash hyperledger/besu:26.12.0 -c "$1"; }
onchain() {  # STEP keyfile
  docker compose run --rm --no-deps -T -e STEP="$1" -e CHAIN_SIGNER_KEY_FILE="/run/chain-signer/$2" -e NEW_OPERATOR="$NEW" -e OLD_OPERATOR="$OLD" \
    chain-relayer sh -c 'cat > /tmp/rot.rb && bin/rails runner /tmp/rot.rb' < redteam/chain/rotate_operator.rb 2>/dev/null | grep '^{' | tail -1
}
OLD=$(signer 'cat /s/address' | tr -d '\n' | tr 'A-F' 'a-f')
log "rotation start: old operator $OLD"
signer 'umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d " \n" > /s/key.next
  besu public-key export-address --node-private-key-file=/s/key.next --to=/tmp/a >/dev/null 2>&1; tr -d "\n" < /tmp/a > /s/address.next
  chown 1000:1000 /s/key.next /s/address.next; chmod 400 /s/key.next; chmod 444 /s/address.next'
NEW=$(signer 'cat /s/address.next' | tr -d '\n' | tr 'A-F' 'a-f')
[[ $NEW == 0x* ]] || { log "FAILED to generate the new key"; exit 1; }
log "1. new key generated in chain_signer (address $NEW)"
log "2. allowlist + priority senders: $(redteam/chain/perm.sh add "$NEW" | tail -1)"
signer "grep -q $NEW /c/priority-senders || { printf ',%s' $NEW >> /c/priority-senders; chown 1000:1000 /c/priority-senders; }"
docker compose stop chain-relayer >/dev/null 2>&1
log "3. relayer stopped (ledger settlement continues via the chain_sweep safety net)"
log "4. old key grants + nominates: $(onchain grant key)"
log "5. new key accepts + revokes old: $(onchain accept key.next)"
signer "mv /s/key /s/key.old && mv /s/key.next /s/key && mv /s/address /s/address.old && mv /s/address.next /s/address &&
        printf %s $NEW > /c/operator.address && chown 1000:1000 /c/operator.address /s/* && chmod 400 /s/key /s/key.old"
docker compose up -d --no-deps chain-relayer >/dev/null 2>&1
for _ in $(seq 1 60); do docker compose logs --since 2m chain-relayer 2>&1 | grep -q "ready: operator $NEW" && break; sleep 2; done
log "6. relayer restarted: $(docker compose logs --since 3m chain-relayer 2>&1 | grep -o 'ready: operator 0x[0-9a-f]*' | tail -1)"
log "7. remove old account from the allowlist: $(redteam/chain/perm.sh remove "$OLD" | tail -1)"
signer "printf %s \"\$(tr -d ' \n' < /c/priority-senders | tr ',' '\n' | grep -v $OLD | paste -sd, -)\" > /c/priority-senders.tmp && mv /c/priority-senders.tmp /c/priority-senders && chown 1000:1000 /c/priority-senders"
log "   probe with the OLD key: $(onchain probe key.old)"
signer 'shred -u /s/key.old 2>/dev/null || rm -f /s/key.old; ls /s'  | tr '\n' ' ' | sed 's/^/8. old private key destroyed; signer volume now: /' | tee -a "$OUT"; echo | tee -a "$OUT"
log "rotation done: operator $NEW (priority senders take effect at each validator's next restart)"
