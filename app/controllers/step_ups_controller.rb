# Approve one risky action with a passkey. The challenge is stored server-side on
# the session row (single use); success grants a 2-minute, one-time approval bound
# to purpose + amount + payee (see StepUp).
class StepUpsController < ApplicationController
  PURPOSES = %w[transfer withdrawal merchant raast standing_order].freeze
  rate_limit to: 20, within: 5.minutes, with: -> { render json: { error: "Too many attempts" }, status: :too_many_requests }

  def options
    return render(json: { error: "No passkey on this account" }, status: :unprocessable_entity) unless current_user.passkeys?
    opts = WebAuthn::Credential.options_for_get(allow: current_user.webauthn_credentials.pluck(:external_id), user_verification: "required")
    Current.session.update_columns(step_up_challenge: opts.challenge, step_up_digest: nil, step_up_expires_at: nil)
    render json: opts
  end

  def create
    digest = action_digest or return render(json: { error: "Unknown action" }, status: :unprocessable_entity)
    challenge = Current.session.step_up_challenge
    Current.session.update_columns(step_up_challenge: nil)   # single use, whatever happens next
    return render(json: { error: "Expired" }, status: :unprocessable_entity) if challenge.blank?
    cred = WebAuthn::Credential.from_get(params.require(:credential).to_unsafe_h.slice("type", "id", "rawId", "response", "authenticatorAttachment", "clientExtensionResults"))
    stored = current_user.webauthn_credentials.find_by!(external_id: cred.id)
    cred.verify(challenge, public_key: stored.public_key, sign_count: stored.sign_count, user_verification: true)
    stored.update!(sign_count: cred.sign_count, last_used_at: Time.current)
    Current.session.grant_step_up!(digest)
    AuditLog.record!("security.step_up_passkey", subject: params[:purpose], amount_minor: @amount)
    render json: { ok: true }
  rescue WebAuthn::Error, ActiveRecord::RecordNotFound, ArgumentError, KeyError
    AuditLog.record!("security.step_up_failed", subject: params[:purpose])
    render json: { error: "Passkey check failed" }, status: :unauthorized
  end

  private

  # The same normalisation the money controllers use, so the digest matches only
  # the exact action the user saw.
  def action_digest
    purpose = params[:purpose].presence_in(PURPOSES) or return
    @amount = parse_rupees(params[:amount]) or return
    target = case purpose
             when "transfer" then User.find_by_handle_or_contact(params[:target])&.id
             when "withdrawal" then params[:target].to_s.gsub(/\s/, "").upcase.presence
             when "merchant" then Merchant.find_by(public_id: params[:target].to_s)&.id                      # web shop QR
             when "raast" then current_user.beneficiaries.find_by(public_id: params[:target].to_s)&.id      # Raast send
             when "standing_order" then standing_order_target(params[:target])
             end
    target && StepUp.digest(purpose:, amount_minor: @amount, target:)
  end

  # Standing orders go to a saved bank payee (public id) or a person (@handle): "ben:<id>" / "user:<id>",
  # the same target ScheduledTransfersController approves.
  def standing_order_target(raw)
    raw = raw.to_s.strip
    return if raw.empty?
    (b = current_user.beneficiaries.find_by(public_id: raw)) ? "ben:#{b.id}" : User.find_by_handle_or_contact(raw)&.then { "user:#{_1.id}" }
  end
end
