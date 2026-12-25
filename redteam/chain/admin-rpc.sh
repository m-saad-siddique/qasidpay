#!/usr/bin/env bash
# Ops: authenticated JSON-RPC on one validator.  redteam/chain/admin-rpc.sh <n> <method> '[params]'
# Runs a throwaway container that mounts the chain_admin volume (RPC admin password) read-only and
# joins only the chain_rpc network. Nothing long-running holds that password.
cd "$(dirname "$0")/../.."
docker run --rm --network qasidpay_chain_rpc -v qasidpay_chain_admin:/a:ro -v "$PWD/redteam/chain:/w:ro" \
  --user 0 --read-only --cap-drop ALL --entrypoint ruby qasidpay-ci:latest /w/admin_rpc.rb "$@"
