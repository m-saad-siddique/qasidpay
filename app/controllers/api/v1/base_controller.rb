module Api
  module V1
    # JSON API. Two kinds of callers:
    #   merchants  -> "Authorization: Bearer sk_test_..."   (server-to-server)
    #   app users  -> "Authorization: Bearer <session token>" from POST /api/v1/auth/token
    class BaseController < ActionController::API
      before_action :set_context
      before_action :set_api_version
      before_action :check_money_params, if: -> { request.post? || request.patch? }   # W8

      # W4 API versioning (Stripe model): a dated version per request header; the answer
      # says which version produced it. Unknown versions are refused, never guessed.
      API_VERSIONS = %w[2026-12-18 2026-12-19].freeze
      LATEST_VERSION = API_VERSIONS.last

      rescue_from ActiveRecord::RecordNotFound, with: -> { render_error(404, "invalid_request", "No such object") }
      rescue_from ActionController::ParameterMissing, with: ->(e) { render_error(400, "invalid_request", e.message) }
      rescue_from ArgumentError, with: ->(e) { render_error(400, "invalid_request", e.message) }
      # W8 money: a hot object (one merchant's balance under 300 parallel refunds) can make a
      # request wait longer than the DB role's lock_timeout. Nothing was committed (the whole
      # transaction rolled back and the Idempotency-Key was released), so this is a retryable
      # 429 lock_timeout with Retry-After - Stripe's answer to the same situation - not a 500.
      rescue_from ActiveRecord::LockWaitTimeout do
        response.set_header("Retry-After", "1")
        render_error(429, "rate_limit_error", "This object is busy with another request right now. Retry with the same Idempotency-Key.", code: "lock_timeout")
      end
      include ApiParamGuard   # W8 fuzz: scalar-only params (+ documented nesting), timestamps, number ranges

      private

      def set_context
        Current.ip_address = request.remote_ip
        Current.request_id = request.request_id
        response.set_header("X-Request-Id", request.request_id)
      end

      def bearer = request.authorization.to_s[/\ABearer (.+)\z/, 1]

      def authenticate_merchant!
        @api_key = ApiKey.authenticate(bearer)
        unless @api_key
          Honeytoken.check("api_key", bearer, ip: request.remote_ip, detail: "#{request.request_method} #{request.path[0, 80]}") if bearer.to_s.start_with?("sk_")   # W8: failure path only
          return render_error(401, "authentication_error", "Invalid API key")
        end
        @merchant = @api_key.merchant
        @mode = @api_key.mode
        verify_request_signature!
      end

      # W8 bots: HMAC request signing (RequestSignature). Checked when the client signs, and
      # REQUIRED when the key or its merchant says so - a leaked bearer key alone is then useless.
      def verify_request_signature!
        return unless request.headers[RequestSignature::HEADER].present? || @api_key.signature_required?
        res = RequestSignature.verify(request, @api_key)
        return if res.ok
        StructuredEvents.emit("audit.api_signature_refused", api_key_id: @api_key.id, merchant_id: @merchant.id, code: res.code)
        render_error(401, "authentication_error", res.message, code: res.code)
      end

      def authenticate_user!
        session_record = bearer && Session.find_signed(bearer, purpose: :api)
        return render_error(401, "authentication_error", "Invalid or expired token") if session_record.nil? || session_record.expired?
        # W8 load: an API token in use must not idle out. Without this the API never refreshed
        # last_seen_at, so every /api/v1/auth/token token (advertised expires_in 12 h) died 15 min
        # after it was issued, busy or not (30-min soak: every customer call 401 from minute 15).
        session_record.touch_seen!   # at most one UPDATE per session per minute
        Current.session = session_record
        @user = session_record.user
      end

      # Money-moving POSTs must be idempotent: the key is REQUIRED, not optional.
      def idempotent(scope)
        key = request.headers["Idempotency-Key"]
        return render_error(400, "invalid_request", "Idempotency-Key header is required") if key.blank?
        res = Idempotency.run(scope:, key:, fingerprint: Idempotency.fingerprint(request)) { yield }
        response.set_header("Idempotent-Replayed", "true") if res.replayed
        render json: res.body, status: res.status
      end

      # W8 money-param hygiene, for every API write: amounts are digits-only minor units
      # (MinorUnits - no hex/octal/exponent/locale/whitespace tricks), and the API is
      # PKR-only, so any other currency is refused instead of a USD amount silently being
      # moved as PKR (Stripe likewise refuses parameters it cannot honour).
      AMOUNT_PARAMS = %w[amount amount_to_capture application_fee_amount].freeze
      def check_money_params
        AMOUNT_PARAMS.each do |k|
          next unless params.key?(k)
          v = params[k]
          next if v.nil? || v == ""   # absent: the endpoint decides (required -> 400, optional -> default)
          next if v.is_a?(String) ? MinorUnits.valid?(v) : (v.is_a?(Integer) && MinorUnits.valid?(v))
          return render_error(400, "invalid_request", "#{k} must be a whole number of minor units: digits only, e.g. 10000 = Rs 100.00", code: "parameter_invalid")
        end
        cur = params[:currency]
        return if cur.nil? || (cur.is_a?(String) && cur.casecmp?("PKR"))
        render_error(400, "invalid_request", "currency must be pkr (this API moves PKR only)", code: "currency_unsupported")
      end

      def set_api_version
        @api_version = request.headers["QasidPay-Version"].presence || LATEST_VERSION
        return render_error(400, "invalid_request", "unknown QasidPay-Version #{@api_version.dup.force_encoding(Encoding::UTF_8).scrub("?")[0, 20]}; supported: #{API_VERSIONS.join(', ')}") unless API_VERSIONS.include?(@api_version)
        response.set_header("QasidPay-Version", @api_version)
      end

      # Cursor pagination, newest first: ?limit=1..100&starting_after=<id>|ending_before=<id>.
      # Cursors are public ids looked up INSIDE the caller's scope (no id probing).
      def paginate(rel, &serialize)
        limit = params.fetch(:limit, 10).to_i.clamp(1, 100)
        if params[:starting_after].present?
          rel = rel.where("#{rel.table_name}.id < ?", rel.find_by!(public_id: params[:starting_after]).id).order(id: :desc)
        elsif params[:ending_before].present?
          rows = rel.where("#{rel.table_name}.id > ?", rel.find_by!(public_id: params[:ending_before]).id).reorder(id: :asc).limit(limit + 1).to_a
          return render(json: { object: "list", data: rows.first(limit).reverse.map(&serialize), has_more: rows.size > limit, url: request.path })
        else
          rel = rel.order(id: :desc)
        end
        rows = rel.limit(limit + 1).to_a
        render json: { object: "list", data: rows.first(limit).map(&serialize), has_more: rows.size > limit, url: request.path }
      end

      # ?expand[]=payment_intent  -> replace the id with the object (one level, allow-listed).
      def expand?(field) = Array(params[:expand]).map(&:to_s).include?(field.to_s)

      def render_error(status, type, message, code: nil)
        render json: { error: { type:, code:, message:, request_id: request.request_id }.compact }, status:
      end

      # W4: run a service call inside idempotent(); domain errors become a 4xx body (the
      # Idempotency record stores it, so a retry replays the same answer).
      SERVICE_ERRORS = [ConnectService::Error, DisputesService::Error, SubscriptionsService::Error, InvoicesService::Error,
                        PayoutsService::Error, ActiveRecord::RecordInvalid].freeze
      def service_result(created: false)
        [created ? 201 : 200, yield]
      rescue PaymentsService::Error => e
        [e.http, error_body("invalid_request", e.message, code: e.code)]
      rescue *SERVICE_ERRORS => e
        [e.is_a?(ActiveRecord::RecordInvalid) ? 400 : 409, error_body("invalid_request", e.message)]
      end

      def error_body(type, message, code: nil) = { error: { type:, code:, message:, request_id: request.request_id }.compact }
    end
  end
end
