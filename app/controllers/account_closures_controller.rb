# W6: the customer closes their own account (Security page). See AccountClosureService.
class AccountClosuresController < ApplicationController
  rate_limit to: 5, within: 15.minutes, only: :create, by: -> { current_user.id }, with: -> { redirect_to security_path, alert: "Too many attempts - try again later." }

  def create
    AccountClosureService.close!(current_user, password: params[:password].to_s)
    cookies.delete(:session_id)
    reset_session
    redirect_to new_session_path, notice: "Your account is closed. We keep identity records for the legally required period, then erase them for good."
  rescue AccountClosureService::Error => e
    redirect_to security_path, alert: "Cannot close the account: #{e.message}."
  end
end
