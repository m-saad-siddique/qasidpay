# A passkey (WebAuthn credential). We store only the PUBLIC key: a database leak
# gives an attacker nothing to log in with, and the private key never leaves the
# user's authenticator (phone, laptop secure enclave, security key).
class WebauthnCredential < ApplicationRecord
  belongs_to :user
  validates :external_id, :public_key, :nickname, presence: true
  validates :nickname, length: { maximum: 60 }
end
