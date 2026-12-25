# OpenBao (open-source Vault fork) for QasidPay — secrets + transit encryption.
#
# Storage: integrated Raft (the production storage engine; one node here,
#          3 or 5 across zones in production).
# Seal:    "static" auto-unseal from a 32-byte key file mounted as a Docker
#          secret (.vault/unseal.key on the host, created by bin/vault-init).
#          DEV TRADE-OFF: the key sits on the same host as the data, so this only
#          protects against theft of the data volume alone. Production uses an
#          external KMS/HSM seal (seal "awskms" / "gcpckms" / "azurekeyvault" /
#          "pkcs11" / "transit"): the root of trust then lives in hardware that
#          never exports the key, and unsealing needs no human and no file.
# Listener: plain HTTP on the Docker "internal" network only (no published port,
#          no route to the internet). Production: TLS 1.3 + mTLS between app and vault.
ui            = false
disable_mlock = true          # mlock needs IPC_LOCK; we drop all capabilities instead
api_addr      = "http://vault:8200"
cluster_addr  = "http://vault:8201"
log_level     = "warn"

storage "raft" {
  path    = "/openbao/file"
  node_id = "qasidpay-bao-1"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}

# Break-glass listener on loopback INSIDE the vault container only (reachable via
# `docker compose exec vault`, i.e. by a host admin). Root tokens are never stored:
# bin/vault-init mints a short-lived one from the recovery key each run (the
# unauthenticated generate-root API is off on the network listener, the OpenBao
# >= 2.5.3 default) and revokes it when done.
listener "tcp" {
  address                                  = "127.0.0.1:8210"
  tls_disable                              = true
  disable_unauthed_generate_root_endpoints = false
}

seal "static" {
  current_key_id = "qasidpay-dev-unseal-1"
  current_key    = "file:///run/secrets/bao_unseal_key"
}

# Audit device: every request/response, with secret values HMAC'd (never in clear).
# Declared in config (not via the API) so a compromised token cannot repoint it.
audit "file" "file" {
  description = "QasidPay audit trail"
  options {
    file_path = "/openbao/logs/audit.log"
    mode      = "0600"
  }
}
