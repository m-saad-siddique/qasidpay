# Register / remove passkeys (Security page). Registration needs a strong or a
# fresh session: a stolen, hours-old password-only session must not be able to
# plant the attacker's own passkey.
class PasskeysController < ApplicationController
  FRESH = 10.minutes
  before_action :require_fresh_or_strong_session!, only: %i[options create destroy]   # removing one too: a stale stolen session must not strip the owner's passkeys
  include PowGate
  before_action -> { refuse_risky_session!("add a passkey") }, only: %i[options create]   # W8 bots: ATO after credential stuffing
  rate_limit to: 10, within: 5.minutes, only: %i[options create], with: -> { render json: { error: "Too many attempts" }, status: :too_many_requests }

  def options
    opts = WebAuthn::Credential.options_for_create(
      user: { id: current_user.ensure_webauthn_id!, name: current_user.email_address, display_name: current_user.full_name },
      exclude: current_user.webauthn_credentials.pluck(:external_id),
      authenticator_selection: { resident_key: "required", user_verification: "required" },
      attestation: "none")
    session[:passkey_registration] = { "challenge" => opts.challenge, "exp" => 2.minutes.from_now.to_i }
    render json: opts
  end

  def create
    reg = session.delete(:passkey_registration)
    return render(json: { error: "Expired, try again" }, status: :unprocessable_entity) unless reg && reg["exp"].to_i > Time.now.to_i
    cred = WebAuthn::Credential.from_create(credential_param)
    cred.verify(reg["challenge"], user_verification: true)
    flags = cred.response.authenticator_data
    rec = current_user.webauthn_credentials.create!(
      external_id: cred.id, public_key: cred.public_key, sign_count: cred.sign_count,
      nickname: params[:nickname].to_s.strip.presence&.first(60) || Device.label_for(request.user_agent),
      aaguid: (cred.response.aaguid rescue nil), transports: Array(params.dig(:credential, :response, :transports)).first(6).map(&:to_s),
      backup_eligible: (flags.respond_to?(:credential_backup_eligible?) && flags.credential_backup_eligible?) || false)
    AuditLog.record!("security.passkey_added", subject: rec.nickname, credential_id: rec.id)
    render json: { ok: true, nickname: rec.nickname }
  rescue WebAuthn::Error, ActiveRecord::RecordInvalid, ArgumentError, KeyError => e
    AuditLog.record!("security.passkey_add_failed", error: e.class.name)
    render json: { error: "Passkey could not be verified" }, status: :unprocessable_entity
  end

  def destroy
    rec = current_user.webauthn_credentials.find(params[:id])
    rec.destroy!
    AuditLog.record!("security.passkey_removed", subject: rec.nickname, credential_id: rec.id)
    redirect_to security_path, notice: "Passkey removed."
  end

  private

  def credential_param = params.require(:credential).to_unsafe_h.slice("type", "id", "rawId", "response", "authenticatorAttachment", "clientExtensionResults")

  def require_fresh_or_strong_session!
    s = Current.session
    return if s.second_factor_passed || s.created_at > FRESH.ago
    msg = "Sign in again (or with 2FA) to change your passkeys"
    return redirect_to(security_path, alert: msg) if action_name == "destroy"
    render json: { error: msg }, status: :forbidden
  end
end
