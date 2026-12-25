# Sign in with a passkey: one step, phishing-resistant, counts as multi-factor
# (something you have + the device's user verification: biometric or PIN).
class PasskeySessionsController < ApplicationController
  allow_unauthenticated_access
  rate_limit to: 20, within: 3.minutes, with: -> { render json: { error: "Too many attempts" }, status: :too_many_requests }

  def options
    opts = WebAuthn::Credential.options_for_get(user_verification: "required")   # discoverable: no allowCredentials
    session[:passkey_login] = { "challenge" => opts.challenge, "exp" => 2.minutes.from_now.to_i }
    render json: opts
  end

  def create
    login = session.delete(:passkey_login)
    return fail!("expired") unless login && login["exp"].to_i > Time.now.to_i
    cred = WebAuthn::Credential.from_get(credential_param)
    stored = WebauthnCredential.includes(:user).find_by(external_id: cred.id) or return fail!("unknown_credential")
    user = stored.user
    return fail!("user_handle_mismatch") if cred.user_handle.present? && cred.user_handle != user.webauthn_id
    return render(json: { error: "Account temporarily locked" }, status: :locked) if user.locked?
    cred.verify(login["challenge"], public_key: stored.public_key, sign_count: stored.sign_count, user_verification: true)
    stored.update!(sign_count: cred.sign_count, last_used_at: Time.current)
    user.register_successful_login!
    start_new_session_for(user, second_factor_passed: true, auth_method: "passkey")
    AuditLog.record!("login.passkey_ok", subject: user.email_address, user:, credential_id: stored.id)
    render json: { ok: true, redirect: after_authentication_url }
  rescue WebAuthn::SignCountVerificationError
    AuditLog.record!("login.passkey_cloned_suspected", subject: stored&.nickname, user: stored&.user)
    fail!("sign_count")
  rescue WebAuthn::Error, ArgumentError, KeyError => e
    fail!(e.class.name.demodulize)
  end

  private

  def credential_param = params.require(:credential).to_unsafe_h.slice("type", "id", "rawId", "response", "authenticatorAttachment", "clientExtensionResults")

  def fail!(why)
    AuditLog.record!("login.passkey_failed", subject: why, user: nil)
    render json: { error: "Passkey sign-in failed" }, status: :unauthorized
  end
end
