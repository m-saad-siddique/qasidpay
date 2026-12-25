# Envelope encryption for card numbers (PCI DSS v4.0.1 req. 3.5 / 3.6):
#
#   KEK  "qasidpay-pan" lives ONLY inside OpenBao's transit engine (never exportable,
#        auto-rotated every 90 days). The app can ask it to make / unwrap data keys,
#        it can never read the KEK itself.
#   DEK  a fresh random AES-256 key per card, returned twice by the vault: plaintext
#        (used once, in memory, then dropped) and wrapped by the KEK (stored).
#   PAN  AES-256-GCM(DEK, iv, PAN, aad = "qasidpay:card-pan:v1") stored next to the
#        wrapped DEK.
#
# A database dump alone is useless (no KEK). The app's AppRole token alone is
# useless too (no ciphertexts). KEK rotation = `rewrap` (the vault re-encrypts the
# wrapped DEK under the newest KEK version; the PAN ciphertext is untouched).
module PanVault
  AAD = "qasidpay:card-pan:v1"
  Sealed = Data.define(:ciphertext, :wrapped_key)

  module_function

  def seal(pan)
    dek, wrapped = backend.datakey(key_name)
    c = OpenSSL::Cipher.new("aes-256-gcm").encrypt
    c.key = dek
    iv = c.random_iv
    c.auth_data = AAD
    ct = c.update(pan.to_s) + c.final
    Sealed.new(ciphertext: Base64.strict_encode64(iv + c.auth_tag + ct), wrapped_key: wrapped)
  ensure
    dek&.replace("\0" * dek.bytesize)   # best effort: don't leave the DEK lying around
  end

  def open(ciphertext, wrapped_key)
    raw = Base64.strict_decode64(ciphertext)
    dek = backend.decrypt(key_name, wrapped_key)
    c = OpenSSL::Cipher.new("aes-256-gcm").decrypt
    c.key = dek
    c.iv = raw[0, 12]
    c.auth_tag = raw[12, 16]
    c.auth_data = AAD
    c.update(raw[28..]) + c.final
  ensure
    dek&.replace("\0" * dek.bytesize)
  end

  def rewrap(wrapped_key) = backend.rewrap(key_name, wrapped_key)
  def key_name = SecureBoot::Secrets.fetch("pan_transit_key", dev: "local-pan")

  # The vault in production and in ci; an in-process stand-in only for local runs
  # without a vault (refused in production).
  def backend
    return SecureBoot::Secrets.vault if SecureBoot::Secrets.vault
    raise SecureBoot::Secrets::Missing, "transit (vault) required in production" if Rails.env.production?
    LocalTransit
  end

  # Same API as the vault's transit engine; KEK derived from secret_key_base. Dev only.
  module LocalTransit
    module_function
    def kek = ActiveSupport::KeyGenerator.new(Rails.application.secret_key_base).generate_key("local-transit-pan", 32)

    def datakey(_name)
      dek = SecureRandom.random_bytes(32)
      [dek.dup, "local:v1:" + Base64.strict_encode64(ActiveSupport::MessageEncryptor.new(kek).encrypt_and_sign(Base64.strict_encode64(dek)))]
    end

    def decrypt(_name, wrapped) = Base64.strict_decode64(ActiveSupport::MessageEncryptor.new(kek).decrypt_and_verify(Base64.strict_decode64(wrapped.delete_prefix("local:v1:"))))
    def rewrap(_name, wrapped) = wrapped
  end
end
