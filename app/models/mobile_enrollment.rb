# W12: a single-use, 5-minute ticket from a successful sign-in (password(+TOTP) or passkey) that lets
# the app enroll ONE device. The challenge is also the Android key-attestation challenge.
class MobileEnrollment < ApplicationRecord
  belongs_to :user
  TTL = 5.minutes
  def self.digest(raw) = OpenSSL::Digest::SHA256.hexdigest(raw.to_s)

  def self.issue!(user:, auth_method:, second_factor:, ip:)
    raw = "qpen_#{SecureRandom.urlsafe_base64(32)}"
    rec = create!(user:, auth_method:, second_factor:, ip: ip.to_s[0, 64], token_digest: digest(raw),
                  challenge: SecureRandom.urlsafe_base64(32), expires_at: TTL.from_now, created_at: Time.current)
    [rec, raw]
  end

  # Atomic: two parallel enrollments with the same ticket -> exactly one gets it.
  def self.consume!(raw)
    rec = find_by(token_digest: digest(raw)) or return nil
    won = where(id: rec.id, used_at: nil).where("expires_at > ?", Time.current).update_all(used_at: Time.current) == 1
    won ? rec : nil
  end
end
