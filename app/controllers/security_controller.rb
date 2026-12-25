# Security centre: 2FA (TOTP), passkeys, and every signed-in device/session with
# revoke-one / revoke-all-others. Idle 15 min and absolute 12 h timeouts apply.
class SecurityController < ApplicationController
  def show
    @user = current_user
    unless @user.totp_enabled
      @user.update!(totp_secret: ROTP::Base32.random) if @user.totp_secret.blank?
      @qr_svg = RQRCode::QRCode.new(@user.totp.provisioning_uri(@user.email_address)).as_svg(module_size: 4, use_path: true, viewbox: true)
    end
    @passkeys = @user.webauthn_credentials.order(:created_at)
    @sessions = @user.sessions.live.includes(:device).order(last_seen_at: :desc).limit(30)
    @new_devices = @user.sessions.live.where(new_device: true).where.not(id: Current.session.id).includes(:device)
    @mobile_devices = policy_scope(MobileDevice).active.order(last_seen_at: :desc).limit(20).to_a   # W12
  end

  # W12: revoke a phone (all its tokens). Like removing a passkey, this needs a session that passed
  # 2FA or is fresh, so a stale stolen browser session cannot lock the owner out of their own phone.
  def revoke_mobile_device
    s = Current.session
    unless s.second_factor_passed || s.created_at > PasskeysController::FRESH.ago
      return redirect_to(security_path, alert: "Sign in again (or with 2FA) to revoke a phone")
    end
    d = policy_scope(MobileDevice).active.find_by!(public_id: params[:id].to_s)
    authorize d, :destroy?
    d.revoke!(reason: "revoked_on_web")
    redirect_to security_path, notice: "Signed out #{d.label}."
  end

  def enable_2fa
    if current_user.verify_totp!(params[:code])
      current_user.update!(totp_enabled: true)
      Current.session.update!(second_factor_passed: true)
      AuditLog.record!("security.2fa_enabled")
      redirect_to security_path, notice: "Two-factor authentication is on."
    else
      redirect_to security_path, alert: "Code did not match. Check your phone's clock and try again."
    end
  end

  # Revoke one session (another device, or an API token - both are session rows).
  def revoke_session
    s = current_user.sessions.find(params[:id])
    s.destroy!
    AuditLog.record!("security.session_revoked", subject: s.device&.label || s.user_agent.to_s[0, 60], session_id: s.id)
    return terminate_and_leave if s.id == Current.session.id
    redirect_to security_path, notice: "Signed out that device."
  end

  def revoke_other_sessions
    n = current_user.sessions.where.not(id: Current.session.id).destroy_all.size
    AuditLog.record!("security.sessions_revoked_all", count: n)
    redirect_to security_path, notice: "Signed out #{n} other #{'session'.pluralize(n)} (browsers and API tokens)."
  end

  private

  def terminate_and_leave
    cookies.delete(:session_id)
    redirect_to new_session_path, notice: "Signed out."
  end
end
