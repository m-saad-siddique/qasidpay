class SessionsController < ApplicationController
  allow_unauthenticated_access only: %i[new create]
  layout "auth"
  # Built-in Rails 8 rate limiting (per IP). Rack::Attack adds per-email limits.
  rate_limit to: 10, within: 3.minutes, only: :create, with: -> { redirect_to new_session_path, alert: "Too many attempts. Try again in a few minutes." }

  include PowGate   # W8 bots

  def new = prepare_pow("login", BotGuard.login_pow_bits(ip: request.remote_ip, email: params[:email_address]))

  def create
    # W8 appsec (sq-02): email_address[]=<victim> used to slip past every per-ACCOUNT defence - the
    # lockout and per-email counters looked up '["victim@..."]' (no such user) while authenticate_by
    # got the raw array (SQL IN) and signed the victim in: unlimited guesses against one account.
    # Only plain strings are credentials, and the SAME normalised email is checked everywhere.
    unless params[:email_address].is_a?(String) && params[:password].is_a?(String)
      return redirect_to(new_session_path, alert: "Wrong email or password.")
    end
    email = params[:email_address].strip.downcase
    # W8 bots: decoy staff logins (honeytokens) and proof-of-work after failures / under attack
    return redirect_to(new_session_path, alert: "Wrong email or password.") if Honeytoken.check("login", email, ip: request.remote_ip, detail: "web sign-in")
    unless pow_passed?("login", BotGuard.login_pow_bits(ip: request.remote_ip, email:))
      return redirect_to new_session_path(email_address: email), alert: "One moment - this browser is being checked. Sign in again."
    end
    user = User.find_by(email_address: email)
    if user&.locked?
      AuditLog.record!("login.locked", subject: user.email_address, user:)
      return redirect_to new_session_path, alert: "Account temporarily locked after failed attempts. Try again later."
    end
    # authenticate_by runs bcrypt even when the email is unknown (no timing oracle).
    if (authed = User.authenticate_by(email_address: email, password: params[:password]))&.closed?
      AuditLog.record!("login.closed_account", subject: "user:#{authed.id}", user: authed)
      redirect_to new_session_path, alert: "This account is closed."
    elsif authed
      prior_failures = authed.failed_logins
      authed.register_successful_login!
      start_new_session_for(authed)
      AuditLog.record!("login.password_ok", subject: authed.email_address, user: authed)
      score_login!(authed, prior_failures)
      redirect_to authed.totp_enabled ? new_two_factor_path : after_authentication_url
    else
      user&.register_failed_login!
      BotGuard.login_failed!(ip: request.remote_ip, email:)
      AuditLog.record!("login.failed", subject: params[:email_address].to_s[0, 100], user: nil)
      redirect_to new_session_path, alert: "Wrong email or password."   # same message either way (no user enumeration)
    end
  end

  # W8 bots: how much a successful sign-in looks like credential stuffing (BotGuard.login_risk).
  # A risky session can still read, but money-out needs a step-up and it cannot add passkeys/payees.
  private def score_login!(user, prior_failures)
    risk = BotGuard.login_risk(ip: request.remote_ip, email: user.email_address, user_agent: request.user_agent,
                               new_device: Current.session.new_device, prior_failures:)
    BotGuard.login_ok!(ip: request.remote_ip)
    return if risk.score.zero?
    Current.session.update_column(:bot_risk, risk.score)
    return if risk.score < 40
    AuditLog.record!("security.risky_login", subject: "session:#{Current.session.id}", user:, score: risk.score, reasons: risk.reasons)
    Notification.notify!(user, "security", "Unusual sign-in", "Someone signed in to your wallet from #{Current.session.device&.label || 'a new browser'}. Not you? Change your password and revoke the session under Security.")
  end

  public

  def destroy
    AuditLog.record!("logout")
    terminate_session
    redirect_to new_session_path, status: :see_other, notice: "Signed out."
  end
end
