# W12: sign-in on a NEW phone and enroll its hardware keys (PROTOCOL §4).
#
#   1. sign_in_password! / sign_in_passkey!  -> single-use enrollment ticket + challenge (5 min)
#      A user with TOTP must give the code: a new device always needs a second factor when one exists.
#      A passkey assertion is phishing-resistant MFA by itself.
#   2. enroll!  -> verifies both proofs-of-possession over the challenge, the attestation and the
#      integrity signals, creates the MobileDevice + its first token pair, notifies the user.
module Mobile
  module Enrollment
    Error = Class.new(StandardError) { attr_accessor :code, :http }
    module_function

    def fail!(code, message, http = 422)
      e = Error.new(message)
      e.code, e.http = code, http
      raise e
    end

    def sign_in_password!(email:, password:, otp:, ip:)
      user = User.find_by(email_address: email.to_s.strip.downcase)
      fail!("account_locked", "Account temporarily locked after failed attempts", 423) if user&.locked?
      authed = User.authenticate_by(email_address: email.to_s, password: password.to_s)   # bcrypt runs either way (no timing oracle)
      unless authed
        user&.register_failed_login!
        AuditLog.record!("mobile.login_failed", subject: email.to_s[0, 100], user: nil)
        fail!("invalid_credentials", "Wrong email or password", 401)
      end
      fail!("account_closed", "This account is closed", 403) if authed.closed?
      second = false
      if authed.totp_enabled
        fail!("otp_required", "Enter the code from your authenticator app", 401) if otp.blank?
        fail!("otp_invalid", "That code did not match", 401) unless authed.verify_totp!(otp)
        second = true
      end
      authed.register_successful_login!
      ticket(authed, "password", second, ip)
    end

    # Discoverable passkey (no username). State is a signed blob; its challenge is single-use.
    def passkey_options
      opts = WebAuthn::Credential.options_for_get(user_verification: "required", relying_party:)
      state = Rails.application.message_verifier("mobile-passkey").generate({ "c" => opts.challenge, "j" => SecureRandom.urlsafe_base64(16) }, expires_in: 2.minutes)
      { request_json: opts.as_json, passkey_state: state }
    end

    def sign_in_passkey!(state:, credential:, ip:)
      data = Rails.application.message_verifier("mobile-passkey").verified(state.to_s) or fail!("passkey_expired", "Passkey request expired", 401)
      fail!("passkey_replayed", "Passkey request already used", 401) unless Signature.fresh_nonce?(0, "pk_#{data['j']}")
      cred = WebAuthn::Credential.from_get(credential, relying_party:)
      stored = WebauthnCredential.includes(:user).find_by(external_id: cred.id) or fail!("passkey_unknown", "Passkey sign-in failed", 401)
      user = stored.user
      fail!("passkey_unknown", "Passkey sign-in failed", 401) if cred.user_handle.present? && cred.user_handle != user.webauthn_id
      fail!("account_locked", "Account temporarily locked", 423) if user.locked?
      fail!("account_closed", "This account is closed", 403) if user.closed?
      cred.verify(data["c"], public_key: stored.public_key, sign_count: stored.sign_count, user_verification: true)
      stored.update!(sign_count: cred.sign_count, last_used_at: Time.current)
      user.register_successful_login!
      ticket(user, "passkey", true, ip)
    rescue WebAuthn::SignCountVerificationError
      AuditLog.record!("login.passkey_cloned_suspected", subject: stored&.nickname, user: stored&.user)
      fail!("passkey_unknown", "Passkey sign-in failed", 401)
    # Decoding errors the gem does not wrap (bad base64url -> ArgumentError, clientDataJSON that is
    # not JSON, authenticatorData that is not CBOR, a signature that is not DER) are a failed sign-in
    # too: 401 passkey_unknown, never a 500 (W8 fuzz fz-06).
    rescue StandardError => e
      raise if e.is_a?(Error) || e.is_a?(ActiveRecord::ActiveRecordError)   # our own answers + DB trouble stay as they are
      AuditLog.record!("mobile.passkey_failed", subject: e.class.name.demodulize, user: nil)
      fail!("passkey_unknown", "Passkey sign-in failed", 401)
    end

    # The web origin plus the app origins (Android: "android:apk-key-hash:<b64url sha256 of the
    # signing cert>", from MOBILE_PASSKEY_ORIGINS). iOS apps use the web origin via associated domains.
    def relying_party
      base = WebAuthn.configuration
      origins = Array(base.allowed_origins) + ENV.fetch("MOBILE_PASSKEY_ORIGINS", "").split(",").map(&:strip).reject(&:empty?)
      WebAuthn::RelyingParty.new(allowed_origins: origins.uniq, id: base.rp_id, name: base.rp_name,
                                 algorithms: base.algorithms, credential_options_timeout: base.credential_options_timeout)
    end

    def ticket(user, method, second, ip)
      rec, raw = MobileEnrollment.issue!(user:, auth_method: method, second_factor: second, ip:)
      AuditLog.record!("mobile.sign_in_ok", subject: user.email_address, user:, method:)
      { enrollment_token: raw, challenge: rec.challenge, expires_in: MobileEnrollment::TTL.to_i, user: { first_name: user.first_name } }
    end

    def enroll!(params:, ip:)
      enrollment = MobileEnrollment.consume!(params[:enrollment_token]) or fail!("enrollment_invalid", "Sign-in expired - sign in again", 401)
      user = enrollment.user
      platform = params[:platform].to_s.presence_in(MobileDevice::PLATFORMS) or fail!("invalid_platform", "platform must be android or ios")
      dpk, ppk = params[:device_public_key].to_s, params[:presence_public_key].to_s
      begin
        Signature.public_key(dpk)
        Signature.public_key(ppk)
      rescue Signature::Invalid => e
        fail!("invalid_key", e.message)
      end
      fail!("invalid_key", "device and presence keys must differ") if dpk == ppk
      c = enrollment.challenge
      fail!("proof_invalid", "device key proof failed", 401) unless Signature.valid?(dpk, params[:proof], Signature.enrollment_payload(c, dpk))
      fail!("proof_invalid", "presence key proof failed", 401) unless Signature.valid?(ppk, params[:presence_proof], Signature.enrollment_payload(c, ppk))

      signals = RiskPolicy.normalize(params[:signals])
      att = Attestation.verify(platform:, challenge: c, device_public_key: dpk, request_hash: Signature.sha256_hex("enroll|#{c}"),
                               key_attestation: params[:key_attestation], integrity: params[:integrity], signals:)
      fail!("attestation_failed", "device attestation failed: #{att[:reason]}", 422) if att[:reject]
      risk = RiskPolicy.level(signals, att[:verdict])

      model = params[:model].to_s.strip[0, 60].presence || platform.capitalize
      device = MobileDevice.create!(
        user:, platform:, model:, os_version: params[:os_version].to_s[0, 20], app_version: params[:app_version].to_s[0, 20],
        label: "#{model} (#{platform == 'ios' ? 'iOS' : 'Android'})", device_public_key: dpk, presence_public_key: ppk,
        device_key_digest: Signature.sha256_hex(dpk), security_level: att[:security_level], attestation_verdict: att[:verdict],
        attestation: att[:details], risk_level: risk, signals:, token_family: SecureRandom.uuid, attested_at: Time.current,
        app_attest_key_id: att[:app_attest_key_id], app_attest_counter: att[:app_attest_counter],
        cooling_off_until: (user.strong_auth_enrolled? || enrollment.second_factor ? nil : MobileDevice::COOLING_OFF.from_now),
        last_seen_at: Time.current, last_ip: ip.to_s[0, 64],
        push_provider: params.dig(:push, :provider).to_s.presence_in(Push::PROVIDERS), push_token: params.dig(:push, :token).to_s[0, 4096].presence)
      RiskPolicy.alert!(device, signals, att[:verdict]) unless risk == "low"
      AuditLog.record!("mobile.device_enrolled", subject: device.public_id, user:, platform:, security_level: device.security_level,
                       verdict: device.attestation_verdict, risk:, method: enrollment.auth_method)
      Notification.notify!(user, "security", "New device signed in: #{device.label}",
                           "If this wasn't you, revoke it in Security and change your password.", url: "/security")
      tokens = TokenService.issue!(device)
      { device: device.as_api(current: device), **tokens.except(:record) }
    rescue ActiveRecord::RecordNotUnique
      fail!("key_reused", "this key is already enrolled", 409)
    end
  end
end
