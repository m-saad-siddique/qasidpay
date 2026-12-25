#!/usr/bin/env bash
# Runs INSIDE a throwaway besu container on the chain network (started by redteam/chain/byzantine.sh).
#   rogue-node.sh peer    <ip>   fresh node key, the REAL genesis: an outsider trying to peer/sync
#   rogue-node.sh genesis <ip>   fresh node key, genesis edited to make ITSELF a 5th validator
#   rogue-node.sh insider <ip>   validator 4's REAL key, genesis edited (other chainId + extra validator)
# Data dir is tmpfs: nothing of a real validator is touched.
set -euo pipefail
mode=$1; ip=$2
mkdir -p /data
cp /chain/config/genesis.json /tmp/genesis.json
key=/data/key
if [[ $mode == insider ]]; then key=/chain/config/node4/key
else head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$key"
fi
me=$(besu public-key export-address --node-private-key-file="$key" 2>/dev/null | grep -o '0x[0-9a-f]\{40\}' | tail -1)
echo "[rogue] mode=$mode ip=$ip address=$me"
if [[ $mode != peer ]]; then
  vals=$(sed -n 's|.*"address":"\(0x[0-9a-f]*\)".*|\1|p' /chain/config/nodes.json | tr -d '\n')
  addrs=$(grep -o '"address":"0x[0-9a-f]*"' /chain/config/nodes.json | cut -d'"' -f4 | sed 's/^/"/;s/$/"/' | paste -sd, -)
  rogue_val=$(besu public-key export-address --node-private-key-file=<(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n') 2>/dev/null | grep -o '0x[0-9a-f]\{40\}' | tail -1)
  extra_val=$([[ $mode == genesis ]] && echo "$me" || echo "$rogue_val")
  echo "[$addrs,\"$extra_val\"]" > /tmp/vals.json
  besu rlp encode --from=/tmp/vals.json --type=QBFT_EXTRA_DATA --to=/tmp/extra.hex >/dev/null 2>&1
  extra=$(tr -d '\n' < /tmp/extra.hex)
  sed -i "s|\"extraData\" : \"0x[0-9a-f]*\"|\"extraData\" : \"$extra\"|" /tmp/genesis.json
  [[ $mode == insider ]] && sed -i 's|"chainId" : 7337|"chainId" : 7999|' /tmp/genesis.json
  echo "[rogue] genesis edited: validators $(cat /tmp/vals.json) chainId $(grep -o '"chainId" : [0-9]*' /tmp/genesis.json)"
fi
exec besu --data-path=/data --genesis-file=/tmp/genesis.json --node-private-key-file="$key" \
  --data-storage-format=BONSAI --sync-mode=FULL --p2p-host="$ip" --p2p-interface="$ip" --p2p-port=30303 \
  --discovery-enabled=false --static-nodes-file=/chain/config/static-nodes.json \
  --rpc-http-enabled --rpc-http-host=127.0.0.1 --rpc-http-api=ETH,NET,ADMIN,QBFT --host-allowlist=localhost,127.0.0.1 \
  --min-gas-price=0 --logging=${ROGUE_LOG:-DEBUG} --color-enabled=false
