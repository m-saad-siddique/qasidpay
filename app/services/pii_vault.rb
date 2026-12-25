# W6: crypto-shredding of personal data (GDPR art. 17 / PECA-style erasure without
# rewriting history). Each user gets their own AES-256 data key (DEK), made by the vault's
# transit engine and stored only WRAPPED by the non-exportable KEK "qasidpay-pii"
# (users.pii_key_wrapped). Identity data (the KYC application: name, father's name, CNIC,
# date of birth, address, occupation, source of funds) is sealed with that DEK
# (AES-256-GCM, AAD binds it to the user and the record).
#
# Shredding = deleting the wrapped DEK. Every sealed copy - in the database, its replicas
# and every BACKUP - becomes unreadable at once, while the ledger (amounts, references,
# hashes, Merkle blocks, chain anchors) is untouched and still verifies.
#   AccountClosureService.close! -> after the AML retention period -> PiiVault.shred!(user)
module PiiVault
  Shredded = Class.new(StandardError)

  module_function

  def key_name = PanVault.key_name.sub(/pan\z/, "pii")   # qasidpay-pii (live), ci-pii (ci), local-pii (dev)

  def seal(user, record_aad, hash)
    dek = data_key(user)
    c = OpenSSL::Cipher.new("aes-256-gcm").encrypt
    c.key = dek
    iv = c.random_iv
    c.auth_data = aad(user, record_aad)
    ct = c.update(JSON.generate(hash)) + c.final
    "v1:" + Base64.strict_encode64(iv + c.auth_tag + ct)
  ensure
    dek&.replace("\0" * dek.bytesize)
  end

  def open(user, record_aad, sealed)
    raise Shredded, "personal data was crypto-shredded" if user.pii_shredded_at || user.pii_key_wrapped.blank?
    raw = Base64.strict_decode64(sealed.delete_prefix("v1:"))
    dek = PanVault.backend.decrypt(key_name, user.pii_key_wrapped)
    c = OpenSSL::Cipher.new("aes-256-gcm").decrypt
    c.key = dek
    c.iv = raw[0, 12]
    c.auth_tag = raw[12, 16]
    c.auth_data = aad(user, record_aad)
    JSON.parse(c.update(raw[28..]) + c.final)
  ensure
    dek&.replace("\0" * dek.bytesize) if dek
  end

  # The user's DEK (plaintext, for immediate use). Created on first use; the wrapped form is
  # written with a conditional UPDATE, so two parallel first uses end up with ONE key.
  def data_key(user)
    raise Shredded, "personal data was crypto-shredded" if user.pii_shredded_at
    if user.pii_key_wrapped.blank?
      _, wrapped = PanVault.backend.datakey(key_name)
      User.where(id: user.id, pii_key_wrapped: nil).update_all(pii_key_wrapped: wrapped)
      user.pii_key_wrapped = User.where(id: user.id).pick(:pii_key_wrapped)
    end
    PanVault.backend.decrypt(key_name, user.pii_key_wrapped)
  end

  # Destroy the key (irreversible). The caller tombstones the plaintext lookup columns.
  def shred!(user)
    User.where(id: user.id).update_all(pii_key_wrapped: nil, pii_shredded_at: Time.current)
    user.reload
  end

  def rewrap!(user) = user.pii_key_wrapped.present? && user.update_columns(pii_key_wrapped: PanVault.backend.rewrap(key_name, user.pii_key_wrapped))

  def aad(user, record_aad) = "qasidpay:pii:v1:user=#{user.id}:#{record_aad}"
end
