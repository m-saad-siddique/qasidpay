#!/usr/bin/env bash
# Healthy = JSON-RPC answers eth_blockNumber (no curl in the besu image: plain bash /dev/tcp).
# W8: validators listen on their chain_rpc address only (node.sh writes it to /tmp/rpc-host).
host=$(cat /tmp/rpc-host 2>/dev/null || echo 127.0.0.1)
exec 3<>"/dev/tcp/$host/8545" || exit 1
body='{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}'
printf 'POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' "${#body}" "$body" >&3
timeout 3 cat <&3 | grep -q '"result":"0x'
