# 3-D Secure-style step-up for an online card payment: the cardholder proves it is
# them (one-time code to their app, or their TOTP) before the money moves.
class CardChallenge < ApplicationRecord
  include HasPublicId
  public_id_prefix "3ds", 16
  belongs_to :card
  belongs_to :payment_intent
  belongs_to :user
  MAX_ATTEMPTS = 3
  def self.digest(code) = OpenSSL::HMAC.hexdigest("SHA256", Rails.application.secret_key_base, "3ds:#{code}")
  def live? = status == "pending" && expires_at.future? && attempts < MAX_ATTEMPTS
end
