# API keys look like  sk_test_<32 random chars>.  We keep only SHA-256(key).
# A database leak therefore leaks no usable keys (same idea as password hashing,
# but a fast hash is fine because the key has 190 bits of randomness).
class ApiKey < ApplicationRecord
  belongs_to :merchant
  belongs_to :rolled_to, class_name: "ApiKey", optional: true
  encrypts :signing_secret            # W8: request-signing secret (RequestSignature); AR-encrypted at rest
  scope :active, -> { where(revoked_at: nil).where("api_keys.expires_at IS NULL OR api_keys.expires_at > ?", Time.current) }

  def self.issue!(merchant:, mode:)
    raw = "sk_#{mode}_#{SecureRandom.alphanumeric(32)}"
    key = create!(merchant:, mode:, prefix: raw[0, 12], token_digest: digest(raw))
    [key, raw]   # raw is returned once and never stored
  end

  def self.authenticate(raw)
    return nil unless raw.is_a?(String) && raw.match?(/\Ask_(test|live)_[A-Za-z0-9]{32}\z/)
    key = active.find_by(token_digest: digest(raw))
    key&.touch_usage!
    key
  end

  def self.digest(raw) = OpenSSL::Digest::SHA256.hexdigest(raw)

  def touch_usage!
    update_column(:last_used_at, Time.current) if last_used_at.nil? || last_used_at < 1.minute.ago
  end

  def revoke! = update!(revoked_at: Time.current)

  # Roll (rotate) this key: issue a successor now; this key expires after `expires_in`
  # (0 = immediately). Both work during the overlap, so a deploy can switch keys
  # without a single failed request.
  def roll!(expires_in: 24.hours)
    transaction do
      lock!
      raise ActiveRecord::RecordInvalid.new(self) if revoked_at || (expires_at && expires_at <= Time.current)
      new_key, raw = self.class.issue!(merchant:, mode:)
      update!(rolled_to: new_key, expires_at: [expires_at, expires_in.from_now].compact.min)
      [new_key, raw]
    end
  end

  def status
    return "revoked" if revoked_at
    return "expired" if expires_at && expires_at <= Time.current
    expires_at ? "expiring" : "active"
  end

  # ---- W8 request signing (RequestSignature) ----
  # A second secret that never travels with requests. Returned once; stored encrypted.
  def enable_signing!(require: false)
    raw = "qss_#{mode}_#{SecureRandom.alphanumeric(40)}"
    update!(signing_secret: raw, require_signature: require || require_signature)
    raw
  end

  def signature_required? = require_signature || merchant.require_signed_requests
end
