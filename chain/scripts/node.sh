#!/usr/bin/env bash
# Start one QasidChain QBFT validator.  Usage: node.sh <n>   (n = 1..4)
#
# W8 hardening (docs/upgrade/W8-parts/chain.md):
#   * P2P listens on the chain network only (10.77.0.1N); JSON-RPC ONLY on the dedicated
#     chain_rpc network (10.78.0.1N) that just web, jobs and chain-relayer join - the shared
#     "internal" network and the P2P network cannot reach it.
#   * RPC authentication on: everything that can change a node (qbft_proposeValidatorVote,
#     perm_*, txpool dumps ...) needs an admin JWT (credentials: rpc-auth.toml from chain-init).
#     Only the read methods the app uses + eth_sendRawTransaction (guarded by the account
#     allowlist) are open.
#   * --strict-tx-replay-protection-enabled: pre-EIP-155 txs (valid on any chain) are refused.
#   * tx pool: the operator is a priority sender (its txs are picked first and evicted last).
set -euo pipefail
n=$1
ip=${CHAIN_SUBNET_PREFIX:-10.77.0}.1$n
rpc_ip=${CHAIN_RPC_SUBNET_PREFIX:-10.78.0}.1$n
echo "$rpc_ip" > /tmp/rpc-host   # healthcheck.sh reads it
NO_AUTH=eth_chainId,eth_blockNumber,eth_getBlockByNumber,eth_getBlockByHash,eth_getBlockTransactionCountByNumber,eth_call,eth_estimateGas,eth_getCode,eth_getBalance,eth_getStorageAt,eth_getLogs,eth_getTransactionByHash,eth_getTransactionReceipt,eth_getTransactionCount,eth_sendRawTransaction,eth_gasPrice,eth_syncing,net_version,net_peerCount,net_listening,web3_clientVersion,rpc_modules,qbft_getValidatorsByBlockNumber,qbft_getValidatorsByBlockHash,qbft_getSignerMetrics,txpool_besuStatistics
auth=()
if [[ -f /chain/config/rpc-auth.toml ]]; then
  auth=(--rpc-http-authentication-enabled --rpc-http-authentication-credentials-file=/chain/config/rpc-auth.toml
        --rpc-http-api-methods-no-auth="$NO_AUTH")
fi
prio=$(tr -d ' \n' < /chain/config/priority-senders 2>/dev/null || cat /chain/config/operator.address)
exec besu \
  --data-path=/data \
  --genesis-file=/chain/config/genesis.json \
  --node-private-key-file=/chain/config/node$n/key \
  --data-storage-format=BONSAI --sync-mode=FULL \
  --p2p-host="$ip" --p2p-interface="$ip" --p2p-port=30303 \
  --discovery-enabled=false --static-nodes-file=/chain/config/static-nodes.json \
  --permissions-nodes-config-file-enabled --permissions-nodes-config-file=/chain/config/permissions_config.toml \
  --permissions-accounts-config-file-enabled --permissions-accounts-config-file=/chain/config/permissions_config.toml \
  --rpc-http-enabled --rpc-http-host="$rpc_ip" --rpc-http-port=8545 \
  --rpc-http-api=ETH,NET,QBFT,WEB3,TXPOOL,PERM --host-allowlist="chain-node-$n,localhost,127.0.0.1,$rpc_ip" \
  "${auth[@]}" \
  --strict-tx-replay-protection-enabled=true \
  --min-gas-price=0 --tx-pool=SEQUENCED --tx-pool-limit-by-account-percentage=1 --tx-pool-max-size=20000 \
  --tx-pool-priority-senders="$prio" \
  --revert-reason-enabled --logging=INFO --color-enabled=false
