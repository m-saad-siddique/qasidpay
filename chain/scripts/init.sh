#!/usr/bin/env bash
# QasidChain one-shot initialiser (runs in the besu image as root, then exits).
# Idempotent: if the network config already exists it only fixes ownership.
#
#   /chain/config  (volume chain_config, read-only for nodes)  genesis, node keys,
#                  static-nodes.json, permissions_config.toml, nodes.json, dev/
#   /chain/signer  (volume chain_signer, mounted ONLY into the relayer)  operator key
#   /data/nodeN    (one volume per validator)  chain database
set -euo pipefail
CFG=/chain/config
SIGNER=/chain/signer
SUBNET_PREFIX=${CHAIN_SUBNET_PREFIX:-10.77.0}

own() { chown -R 1000:1000 "$@"; }

if [[ -f $CFG/genesis.json && -f $CFG/dev/genesis.json && -f $SIGNER/key ]]; then
  echo "[chain-init] config present - nothing to generate"
else
  echo "[chain-init] generating QasidChain network (4 QBFT validators + 1 dev node)"
  rm -rf /tmp/net /tmp/dev && mkdir -p "$CFG" "$SIGNER" "$CFG/dev"
  besu operator generate-blockchain-config --config-file=/chain/src/qbft-network.json \
       --to=/tmp/net --private-key-file-name=key >/dev/null
  cp /tmp/net/genesis.json "$CFG/genesis.json"

  i=0; enodes=(); nodes_json=()
  for dir in $(ls -d /tmp/net/keys/0x* | sort); do
    i=$((i + 1))
    addr=$(basename "$dir")
    pub=$(tr -d '\n' < "$dir/key.pub"); pub=${pub#0x}
    ip="$SUBNET_PREFIX.1$i"
    mkdir -p "$CFG/node$i"
    cp "$dir/key" "$CFG/node$i/key"; cp "$dir/key.pub" "$CFG/node$i/key.pub"
    chmod 400 "$CFG/node$i/key"
    enodes+=("\"enode://$pub@$ip:30303\"")
    nodes_json+=("{\"name\":\"validator-$i\",\"service\":\"chain-node-$i\",\"address\":\"$addr\",\"ip\":\"$ip\",\"rpc\":\"http://chain-node-$i:8545\",\"enode\":\"enode://${pub:0:16}…@$ip:30303\"}")
  done

  # Operator (relayer) account: a fresh random secp256k1 key, never leaves the signer volume.
  umask 077
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$SIGNER/key"
  besu public-key export-address --node-private-key-file="$SIGNER/key" --to=/tmp/signer.addr >/dev/null 2>&1
  operator=$(tr -d '\n' < /tmp/signer.addr)
  echo -n "$operator" > "$SIGNER/address"
  umask 022
  echo -n "$operator" > "$CFG/operator.address"

  (IFS=,; echo "[${enodes[*]}]") > "$CFG/static-nodes.json"
  (IFS=,; echo "[${nodes_json[*]}]") > "$CFG/nodes.json"
  {
    echo "# QasidChain local permissioning: only our validators may peer,"
    echo "# only the QasidPay operator account may send transactions."
    (IFS=,; echo "nodes-allowlist=[${enodes[*]}]")
    echo "accounts-allowlist=[\"$operator\"]"
  } > "$CFG/permissions_config.toml"

  # Single-validator dev/test chain (contract tests, CI). No permissioning, ephemeral data.
  besu operator generate-blockchain-config --config-file=/chain/src/qbft-dev.json \
       --to=/tmp/dev --private-key-file-name=key >/dev/null
  cp /tmp/dev/genesis.json "$CFG/dev/genesis.json"
  cp /tmp/dev/keys/0x*/key "$CFG/dev/key"
  echo "[chain-init] operator account $operator"
fi

# W8: JSON-RPC authentication for every method that can change a node (qbft votes, perm
# reloads, txpool dumps). Nodes only see the bcrypt hash (config volume); the plaintext lives
# in the chain_admin volume, mounted ONLY by one-off ops containers (redteam/chain/rotate-operator.sh).
ADMIN=/chain/admin
if [[ -d $ADMIN && ! -f $CFG/rpc-auth.toml ]]; then
  umask 077
  head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$ADMIN/rpc-admin.password"
  umask 022
  hash=$(besu password hash --password="$(cat "$ADMIN/rpc-admin.password")" 2>/dev/null | tail -1)
  printf '[Users.admin]\npassword = "%s"\npermissions = ["*:*"]\n' "$hash" > "$CFG/rpc-auth.toml"
  echo "[chain-init] RPC admin credentials generated (hash in config, password in chain_admin)"
fi
# W8: senders whose txs the pool prioritises and evicts last (the operator; rotation appends).
[[ -f $CFG/priority-senders ]] || cp "$CFG/operator.address" "$CFG/priority-senders"

own "$CFG" /data
[[ -d $ADMIN ]] && { chown -R 0:0 "$ADMIN"; chmod 700 "$ADMIN"; chmod 600 "$ADMIN"/* 2>/dev/null || true; }
chown -R 1000:1000 "$SIGNER"; chmod 500 "$SIGNER"; chmod 400 "$SIGNER/key"
for n in 1 2 3 4; do mkdir -p "/data/node$n"; done; mkdir -p /data/dev
own /data
echo "[chain-init] ok"
