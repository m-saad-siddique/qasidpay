# Active Record Encryption keys come from the vault (secret/qasidpay/app), never
# from git, the image or env. Rotation: `bin/vault-init rotate-ar-key` makes a new
# primary key and keeps the old ones in active_record_previous_primary_keys; Rails
# encrypts with the LAST key of the list and decrypts with any of them, then
# `bin/rails qasidpay:encryption:reencrypt` rewrites every row with the new key and
# `bin/vault-init retire-ar-keys` drops the old ones.
#
# The migrator role gets no keys at all (it changes schema, never data).
Rails.application.config.active_record.encryption.tap do |c|
  s = SecureBoot::Secrets
  next if s.role == "migrator"
  fetch = ->(name, env, dev) { s[name] || ENV[env] || (s.fallback_allowed? ? dev : raise(s::Missing, "#{name} missing")) }
  primary = fetch.("active_record_primary_key", "AR_ENC_PRIMARY_KEY", "dev-primary-key-not-for-prod-000")
  previous = s["active_record_previous_primary_keys"].to_s.split(",").map(&:strip).reject(&:empty?)
  c.primary_key         = previous.reverse + [primary]        # last one encrypts; all of them decrypt
  c.deterministic_key   = fetch.("active_record_deterministic_key", "AR_ENC_DETERMINISTIC_KEY", "dev-deterministic-key-not-prod-0")
  c.key_derivation_salt = fetch.("active_record_key_derivation_salt", "AR_ENC_SALT", "dev-salt-not-for-production-0000")
end
