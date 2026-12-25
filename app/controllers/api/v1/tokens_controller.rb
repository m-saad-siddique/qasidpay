module Api
  module V1
    class TokensController < BaseController
      def create
        email = params.require(:email).to_s.strip.downcase
        # W8 bots: decoy logins, failure counting (this endpoint used to skip the lockout counter,
        # so slow API credential stuffing never locked an account) and a proof-of-work after failures.
        return render_error(401, "authentication_error", "Wrong email or password") if Honeytoken.check("login", email, ip: request.remote_ip, detail: "api token")
        bits = BotGuard.login_pow_bits(ip: request.remote_ip, email:)
        return pow_required(bits) unless pow_ok?(bits)
        candidate = User.find_by(email_address: email)
        return render_error(423, "authentication_error", "Account locked") if candidate&.locked?
        user = User.authenticate_by(email_address: email, password: params.require(:password))
        unless user
          candidate&.register_failed_login!
          BotGuard.login_failed!(ip: request.remote_ip, email:)
          return render_error(401, "authentication_error", "Wrong email or password")
        end
        return render_error(423, "authentication_error", "Account locked") if user.locked?
        if user.totp_enabled && !user.verify_totp!(params[:otp])
          return render_error(401, "authentication_error", "OTP required", code: "otp_required")
        end
        prior_failures = user.failed_logins
        user.register_successful_login!
        risk = BotGuard.login_risk(ip: request.remote_ip, email:, user_agent: request.user_agent, new_device: false, prior_failures:)
        BotGuard.login_ok!(ip: request.remote_ip)
        s = user.sessions.create!(ip_address: request.remote_ip, user_agent: request.user_agent.to_s[0, 250],
                                  second_factor_passed: user.totp_enabled, last_seen_at: Time.current, bot_risk: risk.score)
        render json: { token: s.signed_id(purpose: :api, expires_in: Session::ABSOLUTE_TIMEOUT), expires_in: Session::ABSOLUTE_TIMEOUT.to_i }, status: 201
      end

      private

      # Headers (or params) QasidPay-PoW-Challenge / QasidPay-PoW-Nonce answer a 428 pow_required.
      def pow_ok?(bits)
        return true unless bits.positive?
        ch = request.headers["QasidPay-PoW-Challenge"].presence || params[:pow_challenge]
        nonce = request.headers["QasidPay-PoW-Nonce"].presence || params[:pow_nonce]
        ProofOfWork.verify(ch, nonce, scope: "login", min_bits: bits).ok
      end

      def pow_required(bits)
        render json: { error: { type: "authentication_error", code: "pow_required", request_id: request.request_id,
                                message: "Too many failed sign-ins: solve the proof-of-work and retry with QasidPay-PoW-Challenge / QasidPay-PoW-Nonce",
                                pow: { challenge: ProofOfWork.issue(scope: "login", bits:), bits:, algorithm: "sha256(challenge + ':' + nonce) has `bits` leading zero bits" } } },
               status: 428
      end
    end
  end
end
