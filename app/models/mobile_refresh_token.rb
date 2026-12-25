# W12: rotating refresh token. Only the SHA-256 of the token is stored. A token is used at most once
# (atomic conditional UPDATE); presenting a used one again = theft => the whole family is revoked.
class MobileRefreshToken < ApplicationRecord
  belongs_to :mobile_device
  def self.digest(raw) = OpenSSL::Digest::SHA256.hexdigest(raw.to_s)
end
