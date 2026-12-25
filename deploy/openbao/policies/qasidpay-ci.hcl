# test runner: its own test-DB credentials and a ci-only transit key. Cannot touch prod keys.
path "secret/data/qasidpay/ci" { capabilities = ["read"] }
path "transit/datakey/plaintext/ci-pan" { capabilities = ["update"] }
path "transit/decrypt/ci-pan" { capabilities = ["update"] }
path "transit/rewrap/ci-pan" { capabilities = ["update"] }
# W6: per-user PII data keys (crypto-shredding, app/services/pii_vault.rb)
path "transit/datakey/plaintext/ci-pii" { capabilities = ["update"] }
path "transit/decrypt/ci-pii" { capabilities = ["update"] }
path "transit/rewrap/ci-pii" { capabilities = ["update"] }
# W8 layers: its own DB client certificate (mTLS to Postgres/PgBouncer, lib/secure_boot/db_tls.rb)
path "pki/issue/pg-client-ci" { capabilities = ["update"] }
# W8 layers: signed ledger audit (app/services/ledger_audit.rb) - derive the per-entry MAC key, sign the
# audit hash chain, read the PUBLIC key to verify. The private keys never leave the vault.
path "transit/hmac/ci-audit-mac/*" { capabilities = ["update"] }
path "transit/sign/ci-audit-sign" { capabilities = ["update"] }
path "transit/keys/ci-audit-sign" { capabilities = ["read"] }
