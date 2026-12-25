#!/bin/sh
# W8 bots: the "residential proxy pool" sidecar (compose service rt-botnet, alpine + NET_ADMIN).
# Adds 1024 extra source addresses (<a.b>.240.0 - <a.b>.243.255 of the subnet web is on) to the
# interface that faces web. The attacker box (redteam-bots) shares this network namespace and
# binds every simulated bot to one of them, so web sees genuine distinct TCP peers.
set -e
web=$(getent hosts web | awk '{print $1}')
pfx=$(echo "$web" | cut -d. -f1-2)
ifc=$(ip -4 -o addr | awk -v p="$pfx." 'index($4, p) == 1 {print $2; exit}')
[ -n "$ifc" ] || { echo "no interface on $pfx.0.0/16"; exit 1; }
for c in 240 241 242 243; do
  h=0
  while [ "$h" -le 255 ]; do
    ip addr add "$pfx.$c.$h/32" dev "$ifc" 2>/dev/null || true
    h=$((h + 1))
  done
done
echo "$pfx" > /tmp/prefix
touch /tmp/ready
echo "botnet ready: $ifc $pfx.240.0/22"
exec sleep infinity
