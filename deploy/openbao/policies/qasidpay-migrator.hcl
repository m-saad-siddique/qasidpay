# deploy-time schema migrations: only the DB owner credentials. No app secrets, no transit.
path "secret/data/qasidpay/db-migrator" { capabilities = ["read"] }
# W8 layers: its own DB client certificate (mTLS to Postgres/PgBouncer, lib/secure_boot/db_tls.rb)
path "pki/issue/pg-client-migrator" { capabilities = ["update"] }
