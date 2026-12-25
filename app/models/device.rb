# A browser we have seen this user sign in from. Recognised by a long-lived,
# random, httponly cookie (we keep only its SHA-256). First sign-in from an
# unknown browser = "new device" -> audit log + a notice on the Security page.
class Device < ApplicationRecord
  belongs_to :user
  has_many :sessions, dependent: :nullify
  COOKIE = :qp_device

  def self.digest(raw) = OpenSSL::Digest::SHA256.hexdigest(raw.to_s)

  def self.recognize(user, raw)
    raw.present? && raw.is_a?(String) ? user.devices.find_by(token_digest: digest(raw)) : nil
  end

  def self.register!(user, user_agent:, ip:)
    raw = SecureRandom.urlsafe_base64(32)
    [user.devices.create!(token_digest: digest(raw), label: label_for(user_agent), last_ip: ip, last_seen_at: Time.current), raw]
  end

  # "Chrome on macOS" - enough for a person to recognise their own device.
  def self.label_for(ua)
    ua = ua.to_s
    browser = case ua
              when /Edg\//i then "Edge"
              when /OPR\//i then "Opera"
              when /Firefox\//i then "Firefox"
              when /Chrome\//i then "Chrome"
              when /Safari\//i then "Safari"
              when /curl/i then "curl"
              when /k6/i then "k6"
              else "Browser"
              end
    os = case ua
         when /iPhone|iPad/i then "iOS"
         when /Android/i then "Android"
         when /Mac OS X|Macintosh/i then "macOS"
         when /Windows/i then "Windows"
         when /Linux/i then "Linux"
         end
    os ? "#{browser} on #{os}" : browser
  end
end
