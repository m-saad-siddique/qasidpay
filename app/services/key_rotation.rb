# Key rotation work that touches data. Keys themselves are rotated in the vault
# (bin/vault-init); this rewrites rows so old keys can be retired.
module KeyRotation
  module_function

  # Every model with `encrypts` -> re-encrypt with the newest primary key.
  # Rails decrypts with any configured key and encrypts with the last one.
  def reencrypt_all!(batch_size: 500)
    Rails.application.eager_load!
    ApplicationRecord.descendants.select { |m| m.encrypted_attributes.present? && !m.abstract_class? }.to_h do |model|
      n = 0
      model.find_each(batch_size:) { |r| r.encrypt; n += 1 }
      [model.name, n]
    end
  end

  def rewrap_cards!
    n = 0
    Card.where.not(pan_wrapped_key: nil).find_each do |c|
      fresh = PanVault.rewrap(c.pan_wrapped_key)
      next if fresh == c.pan_wrapped_key
      c.update_columns(pan_wrapped_key: fresh, updated_at: Time.current)
      n += 1
    end
    n
  end
end
