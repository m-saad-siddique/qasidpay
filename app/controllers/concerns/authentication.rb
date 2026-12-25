module Authentication
  extend ActiveSupport::Concern

  included do
    before_action :require_authentication
    helper_method :authenticated?, :current_user
  end

  class_methods do
    def allow_unauthenticated_access(**options)
      skip_before_action :require_authentication, **options
    end
  end

  private
    def current_user = Current.user
    def authenticated? = resume_session.present?

    def require_authentication
      session_record = resume_session
      return request_authentication unless session_record
      # Logged in with password but 2FA not passed yet -> only the 2FA page is allowed.
      if session_record.user.totp_enabled && !session_record.second_factor_passed
        redirect_to new_two_factor_path
      end
    end

    def resume_session
      Current.session ||= find_session_by_cookie
    end

    def find_session_by_cookie
      return unless (id = cookies.signed[:session_id])
      s = Session.includes(:user).find_by(id:)
      if s&.expired?
        s.destroy
        cookies.delete(:session_id)
        return nil
      end
      s&.touch_seen!
      s
    end

    def request_authentication
      session[:return_to_after_authenticating] = request.url if request.get?
      redirect_to new_session_path, alert: "Please sign in."
    end

    def after_authentication_url
      session.delete(:return_to_after_authenticating) || wallet_url
    end

    def start_new_session_for(user, second_factor_passed: false, auth_method: "password")
      return_to = session[:return_to_after_authenticating]
      reset_session   # new session id after login: blocks session fixation
      session[:return_to_after_authenticating] = return_to if return_to
      device, new_device = recognize_device(user)
      user.sessions.create!(user_agent: request.user_agent.to_s[0, 250], ip_address: request.remote_ip,
                            second_factor_passed:, last_seen_at: Time.current, device:, new_device:, auth_method:).tap do |s|
        Current.session = s
        # Session cookie (not "permanent"): httponly, SameSite=Lax, Secure in production.
        cookies.signed[:session_id] = { value: s.id, httponly: true, same_site: :lax, secure: secure_cookies? }
        if new_device
          AuditLog.record!("security.new_device_login", subject: device.label, user:, device_id: device.id, method: auth_method)
          flash[:notice] = "New sign-in from #{device.label} recorded. Not you? Revoke it under Security."
        end
      end
    end

    # Known browser = valid device cookie for THIS user. Otherwise register a new device.
    def recognize_device(user)
      if (d = Device.recognize(user, cookies.signed[Device::COOKIE]))
        d.update_columns(last_seen_at: Time.current, last_ip: request.remote_ip)
        return [d, false]
      end
      d, raw = Device.register!(user, user_agent: request.user_agent, ip: request.remote_ip)
      d.update_columns(fingerprint: RiskEngine.fingerprint(request))   # W4: multi-accounting signal
      RiskEngine.assess_device(d)
      cookies.signed[Device::COOKIE] = { value: raw, expires: 1.year, httponly: true, same_site: :lax, secure: secure_cookies? }
      [d, true]
    end

    def secure_cookies? = Rails.env.production? && ENV["ALLOW_HTTP"].blank?

    # Dangerous actions need a session that passed a second factor (TOTP or passkey).
    def require_strong_session!
      return if Current.session&.second_factor_passed
      redirect_to security_path, alert: "This needs two-factor sign-in. Turn on 2FA or add a passkey, then sign in again."
    end

    def terminate_session
      Current.session&.destroy
      cookies.delete(:session_id)
    end

    def require_ops! = (redirect_to wallet_path, alert: "Ops only." unless current_user&.ops?)
    def require_merchant! = (redirect_to wallet_path, alert: "Merchant account required." unless current_user&.merchant)
end
