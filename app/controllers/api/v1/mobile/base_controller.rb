module Api
  module V1
    module Mobile
      # W12: the mobile app's API (mobile/docs/PROTOCOL.md). Every call (except sign-in/enroll/config)
      # is a SIGNED request: QP-SIG-1 by the device's hardware key + a 5-minute access token bound to
      # that device. Checks run in the PROTOCOL §2 order; the first failure answers.
      # Responses are never cacheable by intermediaries (no-store), and the server time is on every
      # answer so a phone with a wrong clock can correct itself.
      class BaseController < Api::V1::BaseController
        include Pundit::Authorization
        before_action :mobile_headers
        before_action :limit_body_size!
        before_action :verify_signed_request!
        rescue_from Pundit::NotAuthorizedError, with: -> { render_error(404, "invalid_request", "No such object") }
        rescue_from ::Mobile::Signature::Invalid, with: ->(e) { render_error(400, "invalid_request", e.message) }

        STEP_UP = User::STEP_UP_THRESHOLD
        # Body caps (also enforced at the Caddy edge): JSON is parsed before any signature check, so an
        # unbounded body would be a memory DoS. KYC carries the base64 selfie + CNIC photos.
        MAX_BODY = 64.kilobytes
        MAX_KYC_BODY = 12.megabytes

        private

        def pundit_user = @user

        def mobile_headers
          response.set_header("QP-Server-Time", Time.now.to_i.to_s)
          response.set_header("Cache-Control", "no-store")
          @mode = request.headers["QP-Mode"] == "test" ? "test" : "live"
        end

        def limit_body_size!
          max = request.path == "/api/v1/mobile/kyc" ? MAX_KYC_BODY : MAX_BODY
          size = request.content_length || request.body&.size.to_i
          render_error(413, "invalid_request", "Request body too large (max #{max / 1024} KB)", code: "body_too_large") if size.to_i > max
        end

        def auth_error(code, message, status: 401)
          @auth_error_code = code
          render_error(status, status == 401 ? "authentication_error" : "permission_error", message, code:)
        end

        # PROTOCOL §2. `token: false` only for /token/refresh (it has no access token yet).
        def verify_signed_request!(token: true)
          device = MobileDevice.includes(:user).find_by(public_id: request.headers["QP-Device"].to_s)
          return auth_error("device_unknown", "Unknown device - enroll again") unless device
          return auth_error("device_revoked", "This device was signed out - sign in again") unless device.active? && !device.user.closed?
          ts = Integer(request.headers["QP-Timestamp"].to_s, 10, exception: false)
          return auth_error("timestamp_skew", "Clock skew too large; see QP-Server-Time") if ts.nil? || (Time.now.to_i - ts).abs > ::Mobile::Signature::WINDOW
          nonce = request.headers["QP-Nonce"].to_s
          return auth_error("signature_invalid", "Bad request signature") unless nonce.match?(::Mobile::Signature::NONCE_RE)
          raw_token = bearer
          @canonical = ::Mobile::Signature.canonical(method: request.request_method, path: request.original_fullpath, body: request.raw_post,
                                                     timestamp: ts, nonce:, device_id: device.public_id, access_token: raw_token)
          return auth_error("signature_invalid", "Bad request signature") unless ::Mobile::Signature.valid?(device.device_public_key, request.headers["QP-Signature"], @canonical)
          return auth_error("nonce_replayed", "This request was already received") unless ::Mobile::Signature.fresh_nonce?(device.id, nonce)
          if token
            case ::Mobile::TokenService.check_access(raw_token.to_s, device)
            when :expired then return auth_error("token_expired", "Access token expired - refresh it")
            when :invalid then return auth_error("token_invalid", "Invalid access token")
            end
          end
          @device, @user, @nonce = device, device.user, nonce
          Current.mobile_device = device
          device.touch_seen!(request.remote_ip)
        end

        # The presence key signs the SAME canonical string (first line QP-PRESENCE-1), so the biometric
        # approval covers this exact method + path + body (amount, payee): dynamic linking.
        def presence_status
          @presence_status ||= begin
            sig = request.headers["QP-Presence-Signature"]
            if sig.blank? then :missing
            else ::Mobile::Signature.valid?(@device.presence_public_key, sig, @canonical.sub(/\AQP-SIG-1\n/, "QP-PRESENCE-1\n")) ? :ok : :invalid
            end
          end
        end

        def require_presence!(why = "Confirm with your fingerprint or face")
          case presence_status
          when :missing then auth_error("presence_required", why, status: 403)
          when :invalid then auth_error("presence_invalid", "Biometric approval does not match this request", status: 403)
          end
        end

        # Money out: device risk, new-device cool-off, then presence above the threshold (or always
        # while the device risk is medium). Runs BEFORE idempotent(), so a refused attempt is not
        # stored as the key's answer and the app can retry the same key with a presence signature.
        def money_out_guard!(amount_minor)
          return auth_error("risk_blocked", "Payments are blocked on this device for your safety - contact support", status: 403) if @device.risk_level == "high"
          if @device.cooling_off? && amount_minor > STEP_UP
            return auth_error("new_device_cooling_off", "New devices can send up to #{Books.fmt(STEP_UP)} for 24 hours", status: 403)
          end
          require_presence!("Approve #{Books.fmt(amount_minor)} with your fingerprint or face") if amount_minor > STEP_UP || @device.risk_level == "medium"
        end

        # W8 behaviour score for this money-out (Mobile::MoneyOutRisk). A valid presence signature
        # over this exact request is the app's step-up.
        def risk_context = ::Mobile::MoneyOutRisk.context(device: @device, step_up_passed: presence_status == :ok, mode: @mode)

        # Inside idempotent(...): the service's risk refusal -> the mobile answer. A step-up is a
        # "not yet", like money_out_guard!'s presence_required: the third element tells Idempotency
        # not to keep it as the key's answer (the RiskAlert/counters it wrote still commit), so the
        # app's retry with the same key + QP-Presence-Signature runs. A block is final (and stored).
        # The score and its reasons stay server-side (ops see them on the RiskAlert).
        def risk_answer(code)
          if code == "step_up_required"
            [403, error_body("permission_error", "Approve this payment with your fingerprint or face", code: "presence_required"), Idempotency::NOT_STORED]
          elsif code.to_s.start_with?("risk_")
            [403, error_body("permission_error", "This payment was stopped by our safety checks - contact support if this is wrong", code: "risk_blocked")]
          end
        end

        def amount_param(key = :amount_minor)
          v = params.require(key)
          amount = v.is_a?(Integer) ? v : Integer(v.to_s, 10)
          raise ArgumentError, "#{key} must be a positive integer (paisa)" unless amount.positive? && amount <= 100_000_000_00
          amount
        end

        def initials(name) = name.to_s.split.first(2).map { _1[0] }.join.upcase
        def person(u) = { handle: u.handle, name: u.full_name, initials: initials(u.full_name) }

        # Private ETag revalidation for the app's in-memory copy (never a shared cache).
        def render_if_stale?(key)
          fresh = !stale?(etag: key, public: false)
          response.cache_control.replace(no_cache: true, extras: ["private"])   # => "no-cache, private"
          !fresh
        end
      end
    end
  end
end
