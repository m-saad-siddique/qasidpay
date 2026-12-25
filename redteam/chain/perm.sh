#!/usr/bin/env bash
# Account-allowlist + priority-sender management (ops). Edits chain_config in a throwaway root
# container (network none) and hot-reloads every validator with the authenticated
# perm_reloadPermissionsFromFile (no restart).
#   redteam/chain/perm.sh list
#   redteam/chain/perm.sh add <0xaddr> | remove <0xaddr>
cd "$(dirname "$0")/../.."
cfg() { docker run --rm --user 0 --network none -v qasidpay_chain_config:/c --entrypoint bash hyperledger/besu:26.12.0 -c "$1"; }
current() { cfg "sed -n 's/^accounts-allowlist=//p' /c/permissions_config.toml" | grep -o '0x[0-9a-fA-F]\{40\}' | tr 'A-F' 'a-f'; }
write() {   # addresses...
  local list; list=$(printf '"%s",' "$@"); list="[${list%,}]"
  cfg "sed -i 's|^accounts-allowlist=.*|accounts-allowlist=$list|' /c/permissions_config.toml && chown 1000:1000 /c/permissions_config.toml && chmod 644 /c/permissions_config.toml"
  for n in 1 2 3 4; do echo "node$n reload: $(redteam/chain/admin-rpc.sh $n perm_reloadPermissionsFromFile | grep -o '"result":[^}]*\|"error":{[^}]*}')"; done
  echo "node1 allowlist now: $(redteam/chain/admin-rpc.sh 1 perm_getAccountsAllowlist | grep -o '\[.*\]')"
}
case ${1:-list} in
  list) current ;;
  add) a=$(echo "$2" | tr 'A-F' 'a-f'); write $(current | grep -v "^$a$") "$a" ;;
  remove) a=$(echo "$2" | tr 'A-F' 'a-f'); write $(current | grep -v "^$a$") ;;
  *) echo "usage: perm.sh list|add|remove <addr>"; exit 2 ;;
esac
