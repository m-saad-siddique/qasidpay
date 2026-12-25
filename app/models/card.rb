class Card < ApplicationRecord
  belongs_to :user
  has_many :authorizations, class_name: "CardAuthorization"
  # The PAN is envelope-encrypted with a per-card data key wrapped by the vault's
  # transit KEK (see PanVault). Read it only when it must be shown.
  def pan
    return @pan if defined?(@pan) && @pan
    @pan = PanVault.open(pan_ciphertext, pan_wrapped_key)
  end

  def pan=(value)
    sealed = PanVault.seal(value)
    @pan = value
    self.pan_ciphertext = sealed.ciphertext
    self.pan_wrapped_key = sealed.wrapped_key
    self.pan_fingerprint = self.class.fingerprint(value)   # W4: find a card by PAN at checkout without decrypting all
  end

  # W4: keyed hash of the PAN (PCI DSS 3.5.1: keyed cryptographic hash) - lookup only, not reversible
  def self.fingerprint(pan) = OpenSSL::HMAC.hexdigest("SHA256", Rails.application.key_generator.generate_key("card-pan-fingerprint", 32), pan.to_s.gsub(/\D/, ""))
  KINDS = %w[standard single_use merchant_locked].freeze
  MAX_ACTIVE = 5
  def closed? = status == "closed"
  def single_use? = kind == "single_use"
  def spent_today_minor = authorizations.where(status: %w[held captured]).where(created_at: Time.current.all_day).sum("GREATEST(amount_minor, captured_minor)")

  TEST_BIN = "424242"   # sandbox BIN; real cards come from an issuer-processor

  def self.issue!(user, mode, **attrs)
    body = TEST_BIN + Array.new(9) { rand(10) }.join
    pan = body + luhn_digit(body).to_s
    create!(user:, mode:, pan:, last4: pan[-4..], exp_month: Date.current.month, exp_year: Date.current.year + 4, **attrs)
  end

  def self.luhn_digit(digits)
    sum = digits.reverse.chars.each_with_index.sum do |c, i|
      d = c.to_i
      d *= 2 if i.even?
      d > 9 ? d - 9 : d
    end
    (10 - sum % 10) % 10
  end

  # Dynamic CVV: HMAC(card id, current hour). Nothing to steal from the database.
  def dynamic_cvv(at = Time.current)
    window = at.to_i / 3600
    OpenSSL::HMAC.hexdigest("SHA256", Rails.application.secret_key_base, "cvv:#{id}:#{window}").to_i(16).to_s[-3..]
  end

  def masked = "•••• •••• •••• #{last4}"
  def formatted_pan = pan.scan(/\d{4}/).join(" ")
  def frozen_card? = status == "frozen"
end
