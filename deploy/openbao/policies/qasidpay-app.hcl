# web + jobs: read the app's own secrets, use (never read) the PAN key-encryption key.
path "secret/data/qasidpay/app" { capabilities = ["read"] }
path "transit/datakey/plaintext/qasidpay-pan" { capabilities = ["update"] }
path "transit/decrypt/qasidpay-pan" { capabilities = ["update"] }
path "transit/rewrap/qasidpay-pan" { capabilities = ["update"] }
# W6: per-user PII data keys (crypto-shredding, app/services/pii_vault.rb)
path "transit/datakey/plaintext/qasidpay-pii" { capabilities = ["update"] }
path "transit/decrypt/qasidpay-pii" { capabilities = ["update"] }
path "transit/rewrap/qasidpay-pii" { capabilities = ["update"] }
# W8 layers: its own DB client certificate (mTLS to Postgres/PgBouncer, lib/secure_boot/db_tls.rb)
path "pki/issue/pg-client-app" { capabilities = ["update"] }
# W8 layers: signed ledger audit (app/services/ledger_audit.rb) - derive the per-entry MAC key, sign the
# audit hash chain, read the PUBLIC key to verify. The private keys never leave the vault.
path "transit/hmac/qasidpay-audit-mac/*" { capabilities = ["update"] }
path "transit/sign/qasidpay-audit-sign" { capabilities = ["update"] }
path "transit/keys/qasidpay-audit-sign" { capabilities = ["read"] }
