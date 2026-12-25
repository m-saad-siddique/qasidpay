# W2 chain service: its config at secret/qasidpay/chain, and signing with a transit key
# (ed25519) whose private half never leaves the vault.
path "secret/data/qasidpay/chain" { capabilities = ["read"] }
path "transit/sign/qasidpay-chain" { capabilities = ["update"] }
path "transit/sign/qasidpay-chain/*" { capabilities = ["update"] }
path "transit/verify/qasidpay-chain" { capabilities = ["update"] }
path "transit/verify/qasidpay-chain/*" { capabilities = ["update"] }
path "transit/keys/qasidpay-chain" { capabilities = ["read"] }
