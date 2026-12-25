# PgBouncer (W3): only the password of its own auth_user. It never sees application
# passwords: client SCRAM proofs are passed through to Postgres.
path "secret/data/qasidpay/pgbouncer" { capabilities = ["read"] }
# W8 layers: its server cert (clients -> pgbouncer TLS) and its client cert (pgbouncer -> db mTLS)
path "pki/issue/pgbouncer-server" { capabilities = ["update"] }
path "pki/issue/pg-client-pgbouncer" { capabilities = ["update"] }
