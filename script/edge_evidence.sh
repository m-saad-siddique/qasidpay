#!/usr/bin/env bash
# Edge evidence (W1): headers, HTTP/3, TLS 1.3-only, security.txt, CSP report endpoint.
#   bash script/edge_evidence.sh > docs/evidence/W1-edge-headers.txt
set -uo pipefail
C=(docker run --rm --network qasidpay_edge alpine/curl-http3)
U=https://localhost:8443
echo "# W1 edge & headers evidence ($(date -u +%FT%TZ)) - Caddy $(docker compose exec -T caddy caddy version | cut -d' ' -f1)"
echo
echo "## 1. Response headers (GET $U/session/new, HTTP/2 from the host)"
curl -sk -D - -o /dev/null "$U/session/new" | grep -viE "^(set-cookie|date|etag|x-request-id|link)"
echo "## 2. HTTP/3 (QUIC, UDP 8443): curl --http3-only from a container on the edge network"
"${C[@]}" curl --http3-only -sk -o /dev/null -w 'http_version=%{http_version} status=%{http_code}\n' --connect-to localhost:8443:caddy:8443 "$U/session/new"
echo
echo "## 3. TLS: 1.3 only (Caddy also offers X25519MLKEM768 hybrid PQ key exchange to clients that support it)"
"${C[@]}" curl -sk -v -o /dev/null --connect-to localhost:8443:caddy:8443 "$U/up" 2>&1 | grep -E "SSL connection using|ALPN: server accepted" | sed 's/^\* */  /'
printf '  forcing TLS 1.2 max -> '
"${C[@]}" curl -sk -o /dev/null -w '%{http_code}\n' --tlsv1.2 --tls-max 1.2 --connect-to localhost:8443:caddy:8443 "$U/up" 2>&1 | tail -1
echo "  (curl exit 35 / code 000 = handshake refused: the server offers no TLS 1.2)"
echo
echo "## 4. security.txt (RFC 9116)"
curl -sk -D - "$U/.well-known/security.txt" | grep -viE "^(date|etag|last-modified)"
echo
echo "## 5. internal bank webhook is not reachable through the edge"
curl -sk -o /dev/null -w 'POST /webhooks/bank -> %{http_code}\n' -X POST "$U/webhooks/bank"
echo
echo "## 6. CSP report endpoint (30/min/IP via Rack::Attack, 16 KB max at edge + app, stored in csp_reports)"
curl -sk -o /dev/null -w 'valid report -> %{http_code}\n' -X POST -H 'Content-Type: application/csp-report' \
  --data '{"csp-report":{"document-uri":"https://localhost:8443/evidence?token=x","violated-directive":"script-src","blocked-uri":"https://evil.example/x.js"}}' "$U/csp-reports"
head -c 20000 /dev/zero | tr '\0' 'x' | curl -sk -o /dev/null -w '20 KB body -> %{http_code}\n' -X POST -H 'Content-Type: application/csp-report' --data-binary @- "$U/csp-reports"
printf 'burst of 40 reports from one IP -> '
for _ in $(seq 1 40); do curl -sk -o /dev/null -w '%{http_code} ' -X POST -H 'Content-Type: application/csp-report' --data '{"csp-report":{"violated-directive":"img-src"}}' "$U/csp-reports"; done; echo
echo "stored (last 3):"
docker compose exec -T web bin/rails runner 'CspReport.order(id: :desc).limit(3).each { |r| puts "  #{r.created_at.utc.iso8601} #{r.violated_directive} doc=#{r.document_uri} blocked=#{r.blocked_uri}" }' 2>/dev/null
