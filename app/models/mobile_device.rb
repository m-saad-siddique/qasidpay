# W12: one enrolled install of the mobile app (mobile/docs/PROTOCOL.md). Holds only PUBLIC keys:
# the private halves never leave the phone's Keystore / Secure Enclave. Every API call is signed
# with `device_public_key`'s private half; money step-up with `presence_public_key`'s (biometric).
class MobileDevice < ApplicationRecord
  include HasPublicId
  public_id_prefix "mdev", 20
  belongs_to :user
  has_many :refresh_tokens, class_name: "MobileRefreshToken", dependent: :delete_all
  has_many :push_messages, class_name: "MobilePushMessage", dependent: :delete_all
  encrypts :push_token

  PLATFORMS = %w[android ios].freeze
  VERDICTS = %w[strong device basic failed unverified].freeze
  COOLING_OFF = 24.hours

  scope :active, -> { where(status: "active") }
  validates :platform, inclusion: { in: PLATFORMS }
  validates :label, presence: true, length: { maximum: 80 }

  def active? = status == "active"
  def cooling_off? = cooling_off_until&.future? || false

  # Revoking ends every token of the device at once (the family) and the device itself.
  def revoke!(reason:, by: nil)
    MobileDevice.transaction do
      updated = MobileDevice.where(id:, status: "active").update_all(status: "revoked", revoked_at: Time.current, revoked_reason: reason.to_s[0, 60], updated_at: Time.current)
      MobileRefreshToken.where(mobile_device_id: id, revoked_at: nil).update_all(revoked_at: Time.current)
      reload
      AuditLog.record!("mobile.device_revoked", subject: public_id, user: by || user, reason:, label:) if updated == 1
      updated == 1
    end
  end

  def touch_seen!(ip)
    return if last_seen_at && last_seen_at > 1.minute.ago && last_ip == ip
    update_columns(last_seen_at: Time.current, last_ip: ip.to_s[0, 64])
  end

  def as_api(current: nil)
    { id: public_id, label:, platform:, model:, status:, security_level:, attestation_verdict:, risk_level:,
      cooling_off_until: cooling_off_until&.iso8601, created: created_at.to_i, last_seen: last_seen_at&.to_i, current: current&.id == id }
  end
end
