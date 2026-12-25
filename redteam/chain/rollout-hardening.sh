#!/usr/bin/env bash
# W8: roll out the validator RPC hardening with no chain outage (one validator at a time, f=1).
#   bin/dlock redteam/chain/rollout-hardening.sh
# 1. chain-init: RPC admin credentials + priority-senders (idempotent)
# 2. chain-dev restart (same RPC flags), 3. web/jobs/relayer join chain_rpc,
# 4. validators re-created one by one (RPC moves to chain_rpc, auth on), waiting for 3 peers each time.
source "$(dirname "$0")/lib.sh"
drill_init rollout-hardening
docker compose run --rm chain-init 2>&1 | tail -3 | tee -a "$OUT"
docker compose restart chain-dev >/dev/null 2>&1
for _ in $(seq 1 60); do [[ $(docker inspect -f '{{.State.Health.Status}}' qasidpay-chain-dev-1) == healthy ]] && break; sleep 2; done
log "chain-dev: $(docker inspect -f '{{.State.Health.Status}}' qasidpay-chain-dev-1)"
docker compose up -d --no-deps web jobs chain-relayer 2>&1 | tail -3 | tee -a "$OUT"
for _ in $(seq 1 90); do [[ $(docker inspect -f '{{.State.Health.Status}}' qasidpay-web-1) == healthy ]] && break; sleep 2; done
for n in 1 2 3 4; do
  t0=$SECONDS
  docker compose up -d --no-deps "chain-node-$n" 2>&1 | tail -1 | tee -a "$OUT"
  for _ in $(seq 1 150); do healthy $n && [[ $(peersn $n) == 3 ]] && break; sleep 2; done
  log "validator $n re-created in $((SECONDS - t0))s: healthy=$(healthy $n && echo yes || echo no) peers $(peers) heads $(heads)"
done
wait_chain_ok 300 && log "all 4 validators healthy on the hardened config"
