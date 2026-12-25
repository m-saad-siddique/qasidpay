# W8 appsec/authz helpers for the attacker box (no app code, stdlib only).
require "openssl"

module AppSec
  B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

  def self.base32_decode(s)
    bits = s.to_s.upcase.delete("=").chars.map { B32.index(_1).to_s(2).rjust(5, "0") }.join
    [bits[0, bits.size / 8 * 8]].pack("B*")
  end

  # RFC 6238 TOTP (SHA-1, 6 digits, 30 s) - what an authenticator app computes
  def self.totp(secret, at = Time.now, step: nil)
    step ||= at.to_i / 30
    mac = OpenSSL::HMAC.digest("SHA1", base32_decode(secret), [step].pack("Q>"))
    off = mac.bytes.last & 0x0f
    code = (mac[off, 4].unpack1("N") & 0x7fffffff) % 1_000_000
    code.to_s.rjust(6, "0")
  end

  # TOTP codes are single use (last_totp_step): wait for a step this user has not used yet.
  @used = Hash.new { |h, k| h[k] = [] }
  @mu = Mutex.new
  def self.fresh_totp(secret)
    loop do
      step = Time.now.to_i / 30
      claimed = @mu.synchronize { @used[secret].include?(step) ? false : (@used[secret] << step; true) }
      return totp(secret, step:) if claimed
      sleep(30 - Time.now.to_i % 30 + 0.3)
    end
  end

  # Browser login with password (+ TOTP when the persona has one).
  def self.login(email, password, totp_secret: nil, base: RT::BASE, mode: "test")
    c = RT::Client.new(base:)
    c.login!(email, password)
    if totp_secret
      r = c.submit("/two_factor", { code: fresh_totp(totp_secret) }, from: "/two_factor/new")
      raise "2FA failed for #{email}: #{r.code} #{r.location}" if r.location.to_s.include?("two_factor")
      c.page("/wallet")
    end
    c.submit("/mode", { mode:, _method: "patch" }) if mode
    c.page("/wallet")
    c
  end

  def self.refused?(status) = !status.to_i.between?(200, 299)
end
