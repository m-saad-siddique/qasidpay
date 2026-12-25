# Second step of login: 6-digit TOTP code from an authenticator app.
class TwoFactorsController < ApplicationController
  skip_before_action :require_authentication
  before_action { redirect_to new_session_path unless resume_session }
  layout "auth"
  rate_limit to: 6, within: 5.minutes, only: :create, with: -> { redirect_to new_two_factor_path, alert: "Too many codes. Wait a few minutes." }

  def new; end

  def create
    if current_user.verify_totp!(params[:code])
      Current.session.update!(second_factor_passed: true, auth_method: "password+totp")
      AuditLog.record!("login.2fa_ok")
      redirect_to after_authentication_url
    else
      AuditLog.record!("login.2fa_failed")
      redirect_to new_two_factor_path, alert: "That code did not work."
    end
  end
end
