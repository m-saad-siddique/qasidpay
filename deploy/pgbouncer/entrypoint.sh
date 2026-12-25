#!/bin/sh
# Log in to OpenBao with this container's own AppRole, fetch the PgBouncer auth
# user's password, write it to tmpfs (never to the image, env or logs), start PgBouncer.
# Application passwords are NOT here: PgBouncer looks up the SCRAM verifier of the
# connecting role with auth_query and passes the client's SCRAM proof through.
set -eu
umask 077
dir=/tmp/pgbouncer; mkdir -p "$dir"
creds=${VAULT_APPROLE_FILE:-/run/secrets/vault_approle}
for i in $(seq 1 30); do
  token=$(jq -c '{role_id, secret_id}' "$creds" | curl -sf --data @- "$VAULT_ADDR/v1/auth/approle/login" | jq -r .auth.client_token) && [ -n "$token" ] && [ "$token" != null ] && break
  echo "pgbouncer: waiting for the vault ($i)"; sleep 2
done
printf 'X-Vault-Token: %s\n' "$token" > "$dir/hdr"          # header from a file: the token never appears in argv
pw=$(curl -sf -H @"$dir/hdr" "$VAULT_ADDR/v1/secret/data/qasidpay/pgbouncer" | jq -r .data.data.auth_password)
# W8 layers (PGB_TLS=1): TLS 1.3 both ways with certificates from the vault's internal CA.
#   clients -> pgbouncer: our server cert (CN=pgbouncer), client certs REQUIRED (verify-full)
#   pgbouncer -> db:      our client cert (CN=qasidpay_pgbouncer), db cert verified for host "db"
# Keys live only in this tmpfs; a background loop re-issues them every 10 days and SIGHUPs.
issue_tls() {   # $1 = vault header file
  for pair in pgbouncer-server:pgbouncer:server pg-client-pgbouncer:qasidpay_pgbouncer:client; do
    role=${pair%%:*}; rest=${pair#*:}; cn=${rest%%:*}; kind=${rest#*:}
    out=$(printf '{"common_name":"%s","ttl":"720h"}' "$cn" | curl -sf -H @"$1" --data @- "$VAULT_ADDR/v1/pki/issue/$role") || return 1
    printf '%s' "$out" | jq -r .data.private_key > "$dir/tls/$kind.key.tmp" && mv "$dir/tls/$kind.key.tmp" "$dir/tls/$kind.key"
    printf '%s' "$out" | jq -r .data.certificate > "$dir/tls/$kind.crt.tmp" && mv "$dir/tls/$kind.crt.tmp" "$dir/tls/$kind.crt"
    printf '%s' "$out" | jq -r '(.data.ca_chain // [.data.issuing_ca]) | join("\n")' > "$dir/tls/ca.crt"
  done
  unset out
}
ini=/etc/pgbouncer/pgbouncer.ini
if [ "${PGB_TLS:-0}" = 1 ]; then
  mkdir -p "$dir/tls"
  issue_tls "$dir/hdr" || { echo "pgbouncer: cannot get TLS certificates from the vault" >&2; exit 1; }
  { cat /etc/pgbouncer/pgbouncer.ini; cat <<TLS
client_tls_sslmode = verify-full
client_tls_protocols = tlsv1.3
client_tls_key_file = $dir/tls/server.key
client_tls_cert_file = $dir/tls/server.crt
client_tls_ca_file = $dir/tls/ca.crt
server_tls_sslmode = verify-full
server_tls_protocols = tlsv1.3
server_tls_key_file = $dir/tls/client.key
server_tls_cert_file = $dir/tls/client.crt
server_tls_ca_file = $dir/tls/ca.crt
TLS
  } > "$dir/pgbouncer.ini"
  ini=$dir/pgbouncer.ini
  me=$$
  ( while sleep 864000; do
      t=$(jq -c '{role_id, secret_id}' "$creds" | curl -sf --data @- "$VAULT_ADDR/v1/auth/approle/login" | jq -r .auth.client_token) || continue
      printf 'X-Vault-Token: %s\n' "$t" > "$dir/hdr2"; unset t
      issue_tls "$dir/hdr2" && kill -HUP "$me" && echo "pgbouncer: TLS certificates renewed"
      curl -sf -X POST -H @"$dir/hdr2" "$VAULT_ADDR/v1/auth/token/revoke-self" >/dev/null || true
      rm -f "$dir/hdr2"
    done ) &
fi
curl -sf -X POST -H @"$dir/hdr" "$VAULT_ADDR/v1/auth/token/revoke-self" >/dev/null || true
rm -f "$dir/hdr"
[ -n "$pw" ] && [ "$pw" != null ] || { echo "pgbouncer: no auth password in the vault" >&2; exit 1; }
printf '"qasidpay_pgbouncer" "%s"\n' "$pw" > "$dir/userlist.txt"
unset pw token
exec pgbouncer "$ini"
