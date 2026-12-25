# W12: short-lived access tokens + rotating refresh tokens bound to ONE device (PROTOCOL §3).
#
#   access  "qpat_" + MessageVerifier({d: device id, f: token family}), 5 minutes. Useless without
#           the device key: every request must also carry a fresh QP-SIG-1 signature (ath = its hash).
#   refresh "qprt_" + 32 random bytes; only SHA-256 stored. Rotated on every use with an atomic
#           conditional UPDATE. A used token presented again = it was copied => the family AND the
#           device are revoked (OAuth 2.0 Security BCP, RFC 9700 §4.14.2 "refresh token rotation").
#
# Race grace (PROTOCOL §3 "Refresh race", W8 finding): the ONLY reuse that is not theft is the
# device's own parallel refresh - same device, proven by a fresh QP-SIG-1 signature of its
# non-exportable key, within RACE_GRACE of the winning use, while the winner's successor is still
# unused. That answers 409 refresh_conflict and revokes nothing, but at most RACE_MAX_LOSERS times
# per token (atomic slots in mobile_nonces) and every time audited. Everything else is theft and
# revokes the device + family: reuse after the grace, after the successor was used, beyond the loser
# budget, from another device, or a live refresh token presented WITHOUT a valid device signature
# (unknown device / bad signature: the token left the phone - `leaked!`).
module Mobile
  module TokenService
    ACCESS_TTL = 5.minutes
    REFRESH_TTL = 30.days
    REFRESH_ABSOLUTE = 90.days
    RACE_GRACE = 2.seconds
    RACE_MAX_LOSERS = 2   # a single-flight app + one background context; a third loser is not a client race
    # Server-enforced auto-lock: a refresh token that sat unused this long can only be redeemed
    # together with a presence (biometric) signature - the app "unlock" is proven to the server.
    UNLOCK_AFTER = 10.minutes
    Invalid = Class.new(StandardError)
    Expired = Class.new(StandardError)
    Reused = Class.new(StandardError)
    Conflict = Class.new(StandardError)   # lost a parallel refresh race with the SAME token (no theft signal)

    module_function

    def verifier = Rails.application.message_verifier("mobile-access-v1")

    def issue!(device, absolute_expires_at: nil)
      raw = "qprt_#{SecureRandom.urlsafe_base64(32)}"
      now = Time.current
      abs = absolute_expires_at || now + REFRESH_ABSOLUTE
      tok = MobileRefreshToken.create!(mobile_device: device, family: device.token_family, digest: MobileRefreshToken.digest(raw),
                                       expires_at: [now + REFRESH_TTL, abs].min, absolute_expires_at: abs, created_at: now)
      { access_token: access_token(device), access_expires_in: ACCESS_TTL.to_i, refresh_token: raw,
        refresh_expires_in: (tok.expires_at - now).to_i, record: tok }
    end

    def access_token(device)
      "qpat_#{verifier.generate({ 'd' => device.id, 'f' => device.token_family }, purpose: :mobile_access, expires_in: ACCESS_TTL)}"
    end

    # => :ok | :expired | :invalid  (the device row was already loaded and checked by the caller)
    def check_access(raw, device)
      return :invalid unless raw.to_s.start_with?("qpat_")
      data = verifier.verified(raw.delete_prefix("qpat_"), purpose: :mobile_access)
      return expired_or_invalid(raw) unless data
      ok = data["d"] == device.id && ActiveSupport::SecurityUtils.secure_compare(data["f"].to_s, device.token_family.to_s)
      ok ? :ok : :invalid
    rescue ActiveSupport::MessageVerifier::InvalidSignature
      :invalid
    end

    # A correctly signed but expired token reads as nil; tell "expired" (client refreshes) from forged.
    def expired_or_invalid(raw)
      verifier.valid_message?(raw.delete_prefix("qpat_")) ? :expired : :invalid
    rescue StandardError
      :invalid
    end

    # true when this (own, unused) refresh token is idle past UNLOCK_AFTER. Stolen/reused tokens
    # are NOT stopped here, so refresh! still sees them and revokes the family.
    def unlock_required?(device:, raw:)
      tok = MobileRefreshToken.find_by(digest: MobileRefreshToken.digest(raw.to_s))
      tok.present? && tok.mobile_device_id == device.id && tok.used_at.nil? && tok.created_at < UNLOCK_AFTER.ago
    end

    def refresh!(device:, raw:)
      tok = MobileRefreshToken.find_by(digest: MobileRefreshToken.digest(raw)) or raise Invalid, "unknown refresh token"
      owner = tok.mobile_device
      # A client race (two parallel refreshes from the SAME, signature-verified device within a
      # moment, the successor still unused) is a conflict, not theft - the OAuth "reuse interval".
      if tok.used_at && tok.mobile_device_id == device.id && tok.used_at > RACE_GRACE.ago && tok.revoked_at.nil? &&
         !MobileRefreshToken.where(id: tok.replaced_by_id).where.not(used_at: nil).exists?
        if race_slot?(tok)
          AuditLog.record!("mobile.refresh_race", subject: device.public_id, user: owner.user)
          raise Conflict, "this refresh token was just used by another request"
        end
        reuse_detected!(owner, presented_by: device, why: "race budget exhausted")
        raise Reused, "refresh token reuse detected - device signed out"
      end
      # Used before, or presented by a DIFFERENT device: the token left its device => theft.
      if tok.used_at || tok.mobile_device_id != device.id
        reuse_detected!(owner, presented_by: device)
        raise Reused, "refresh token reuse detected - device signed out"
      end
      raise Invalid, "refresh token revoked" if tok.revoked_at || tok.family != owner.token_family || !owner.active?
      raise Expired, "refresh token expired - sign in again" if tok.expires_at.past? || tok.absolute_expires_at.past?

      MobileRefreshToken.transaction(requires_new: true) do
        won = MobileRefreshToken.where(id: tok.id, used_at: nil, revoked_at: nil).update_all(used_at: Time.current) == 1
        raise Conflict, "this refresh token is being used by another request" unless won
        pair = issue!(owner, absolute_expires_at: tok.absolute_expires_at)
        MobileRefreshToken.where(id: tok.id).update_all(replaced_by_id: pair[:record].id)
        pair
      end
    end

    # One of RACE_MAX_LOSERS one-shot slots for this token (INSERT ... ON CONFLICT: atomic under
    # parallel requests; the rows expire with the nonce purge, long after the 2 s grace).
    def race_slot?(tok)
      (1..RACE_MAX_LOSERS).any? { |i| Signature.fresh_nonce?(tok.mobile_device_id, "rr_#{tok.id}_#{i}") }
    end

    # A live refresh token arrived on /token/refresh without a valid signature of its own device's
    # key (unknown device id, or a signature by another key): it was copied off the phone. The thief
    # gets nothing either way; revoking here also stops them retrying until they get a key. Timestamp
    # skew and nonce replays are NOT treated as leaks (a real phone with a wrong clock, a transport
    # retry of the same bytes), and a token that is unknown / already revoked changes nothing.
    def leaked!(raw, presented_device_id:, why:)
      tok = MobileRefreshToken.includes(:mobile_device).find_by(digest: MobileRefreshToken.digest(raw.to_s)) or return false
      owner = tok.mobile_device
      return false if tok.revoked_at || !owner&.active? || tok.family != owner.token_family
      reuse_detected!(owner, presented_by: owner, why: "#{why} (presented as #{presented_device_id.to_s[0, 40].presence || '-'})")
      true
    end

    def reuse_detected!(device, presented_by:, why: "used twice")
      device.revoke!(reason: "refresh_token_reuse")
      presented_by.revoke!(reason: "refresh_token_reuse") if presented_by.id != device.id && presented_by.user_id == device.user_id
      AuditLog.record!("mobile.refresh_token_reused", subject: device.public_id, user: device.user, presented_by: presented_by.public_id, why:)
      Notification.notify!(device.user, "security", "We signed out #{device.label}",
                           "A sign-in token was used twice, which usually means it was copied. Sign in again on that phone.")
      RiskEngine.flag(device.user, "refresh_token_reuse", "high", :block, "refresh token replayed for #{device.public_id}", device_id: device.public_id)
    end
  end
end
