#!/bin/sh
# W8 layers: start Postgres with TLS when the server certificate is present (made by
# `bin/dlock bin/vault-init tls` into the pgtls volume), plain otherwise (first boot, before the
# vault exists). With TLS: TLS 1.3 only, client certs verified against the internal CA, and the
# strict pg_hba.tls.conf (TLS + client cert + SCRAM for every network connection).
set -eu
if [ -s /tls/server.crt ] && [ -s /tls/server.key ] && [ -s /tls/ca.crt ]; then
  set -- "$@" -c ssl=on -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tls/server.key -c ssl_ca_file=/tls/ca.crt \
              -c ssl_min_protocol_version=TLSv1.3 -c hba_file=/etc/postgresql/pg_hba.tls.conf
  echo "start.sh: TLS on (strict hba)"
else
  echo "start.sh: no server certificate in /tls - TLS OFF (run bin/dlock bin/vault-init tls)"
fi
exec docker-entrypoint.sh "$@"
