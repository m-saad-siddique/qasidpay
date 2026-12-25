#!/usr/bin/env bash
# Single-validator QBFT dev chain for contract tests / CI. No permissioning;
# every test run deploys its own fresh contract instances.
set -euo pipefail
echo 127.0.0.1 > /tmp/rpc-host
# W8: same RPC hardening as the validators (node.sh): admin methods need auth, no unprotected txs.
NO_AUTH=$(sed -n 's/^NO_AUTH=//p' /chain/scripts/node.sh)
auth=()
[[ -f /chain/config/rpc-auth.toml ]] && auth=(--rpc-http-authentication-enabled
  --rpc-http-authentication-credentials-file=/chain/config/rpc-auth.toml --rpc-http-api-methods-no-auth="$NO_AUTH")
exec besu \
  --data-path=/data \
  --genesis-file=/chain/config/dev/genesis.json \
  --node-private-key-file=/chain/config/dev/key \
  --data-storage-format=BONSAI --sync-mode=FULL \
  --discovery-enabled=false --p2p-port=30303 \
  --rpc-http-enabled --rpc-http-host=0.0.0.0 --rpc-http-port=8545 \
  --rpc-http-api=ETH,NET,QBFT,WEB3,TXPOOL --host-allowlist="chain-dev,localhost,127.0.0.1" \
  "${auth[@]}" --strict-tx-replay-protection-enabled=true \
  --min-gas-price=0 --tx-pool=SEQUENCED --tx-pool-limit-by-account-percentage=1 \
  --revert-reason-enabled --logging=WARN --color-enabled=false
