# W8 appsec (fuzz): errors raised OUTSIDE an API controller's rescue_from - a JSON body
# that does not parse (ParamsWrapper), a query string that is too deep / not UTF-8, an
# unknown /api/ route, or an unexpected crash - used to answer with Rails' generic
# {"status":400,"error":"Bad Request"}. API clients (and the mobile app) then had to
# handle two error shapes. Every /api/ error now has the API's one shape
#   {"error": {"type", "code", "message", "request_id"}}
# and never a stack trace, SQL or a class name (the cause stays in the server log under
# the same request id). Everything else keeps Rails' public error pages.
module W8
  class ApiErrorsApp
    MESSAGES = {
      400 => ["parameters_unparseable", "The request body or query string could not be parsed (check the JSON, the encoding and the nesting depth)"],
      404 => ["resource_missing", "Unrecognized request URL. See /api/v1/openapi.json"],
      405 => ["method_not_allowed", "This HTTP method is not allowed here"],
      406 => ["not_acceptable", "This API only answers application/json"],
      413 => ["request_too_large", "The request is too large"],
      415 => ["unsupported_media_type", "Unsupported Content-Type"],
      422 => ["unprocessable", "The request could not be processed"],
      503 => ["service_unavailable", "A backing service is briefly unavailable. Retry after a second with the same Idempotency-Key."]
    }.freeze

    def initialize(fallback) = @fallback = fallback

    def call(env)
      return @fallback.call(env) unless env["action_dispatch.original_path"].to_s.start_with?("/api/")
      status = env["PATH_INFO"].to_s.delete_prefix("/").to_i
      status = 500 unless status.between?(400, 599)
      code, message = MESSAGES.fetch(status) do
        status >= 500 ? ["internal_error", "Something went wrong on our side. It is safe to retry with the same Idempotency-Key."] : ["invalid_request", "Invalid request"]
      end
      rid = env["action_dispatch.request_id"]
      body = { error: { type: status >= 500 ? "api_error" : "invalid_request", code:, message:, request_id: rid }.compact }
      headers = { "content-type" => "application/json; charset=utf-8", "x-request-id" => rid.to_s, "cache-control" => "no-store" }
      headers["retry-after"] = "1" if status == 503
      [status, headers, [JSON.generate(body)]]
    end
  end
end

Rails.application.config.exceptions_app = W8::ApiErrorsApp.new(ActionDispatch::PublicExceptions.new(Rails.public_path))

# W8 load (chaos drill, PgBouncer SIGKILLed under load): the 4-5 s without a database connection
# answered 107 requests with HTTP 500 "internal_error". It is not a bug in the request but a backing
# service that is briefly gone: 503 + Retry-After is the retryable answer clients, SDKs and load
# balancers understand (nothing was committed: the transaction never started or was rolled back).
# rescue_responses is looked up by the EXACT class name (no ancestors): every connection-error class
# is listed. Chaos re-run (chaos2): PgBouncer's name did not resolve for ~1 s while its container
# restarted -> ActiveRecord::DatabaseConnectionError (a ConnectionNotEstablished subclass) -> 500.
ActionDispatch::ExceptionWrapper.rescue_responses.merge!(
  "ActiveRecord::ConnectionNotEstablished" => :service_unavailable,
  "ActiveRecord::DatabaseConnectionError" => :service_unavailable,
  "ActiveRecord::ConnectionTimeoutError" => :service_unavailable,
  "ActiveRecord::ExclusiveConnectionTimeoutError" => :service_unavailable,
  "ActiveRecord::ConnectionFailed" => :service_unavailable
)

# A malformed multipart body (bad/too long boundary, no input, too many parts) is the
# client's fault: Rack marks these errors Rack::BadRequest, but Rails did not map them, so
# they became HTTP 500 (found by the fuzzer: Content-Type multipart/form-data; boundary=x).
ActionDispatch::ExceptionWrapper.rescue_responses.merge!(
  %w[MissingInputError MultipartPartLimitError MultipartTotalPartLimitError EmptyContentError BoundaryTooLongError]
    .select { Rack::Multipart.const_defined?(_1, false) }
    .to_h { ["Rack::Multipart::#{_1}", :bad_request] }
)

# ...and Rack::MethodOverride (which runs BEFORE ShowExceptions) parses a POST body to look
# for `_method`: a multipart body without its boundary raised BoundaryTooLongError there,
# outside Rails' error handling, and Puma answered "500 unhandled lowlevel error". This
# outermost guard answers every such Rack::BadRequest with a 400 (API shape under /api/).
module W8
  class RackBadRequestGuard
    FORM_TYPES = %w[multipart/form-data application/x-www-form-urlencoded].freeze

    def initialize(app, eager: false)
      @app = app
      @eager = eager
    end

    def call(env)
      # eager (inside ShowExceptions): parse a form body HERE, once, so a body Rack cannot
      # parse is a 400 now - not a failsafe 500 later, when ShowExceptions re-reads it to
      # pick the error format for an unrelated error (fuzzer: PUT to an unrouted /api/ path
      # with a 100 KB body and "multipart/form-data; boundary=x"). Rack caches the result,
      # so the app does not parse it twice.
      Rack::Request.new(env).POST if @eager && FORM_TYPES.include?(env["CONTENT_TYPE"].to_s.split(";").first.to_s.strip.downcase)
      @app.call(env)
    rescue Rack::BadRequest
      if env["PATH_INFO"].to_s.start_with?("/api/")
        body = { error: { type: "invalid_request", code: "parameters_unparseable", message: "The request body could not be parsed (malformed multipart or form data)" } }
        [400, { "content-type" => "application/json; charset=utf-8", "cache-control" => "no-store" }, [JSON.generate(body)]]
      else
        [400, { "content-type" => "text/plain; charset=utf-8" }, ["Bad Request"]]
      end
    end
  end
end
Rails.application.config.middleware.insert_before 0, W8::RackBadRequestGuard
# ...and once more INSIDE ShowExceptions: a body that fails to parse deeper in the stack would
# otherwise reach ShowExceptions, which parses it AGAIN to choose the error format and falls back
# to Rails' failsafe 500 (fuzzer: "Error during failsafe response: multipart boundary not found").
Rails.application.config.middleware.insert_after ActionDispatch::ShowExceptions, W8::RackBadRequestGuard, eager: true
