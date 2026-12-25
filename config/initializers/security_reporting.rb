# CSP violation reporting. Rails' CSP DSL knows report-uri but not the newer
# Reporting API, so this middleware appends "report-to csp" to the policy Rails
# built and announces the endpoint (Reporting-Endpoints, W3C Reporting API).
# Browsers that support report-to ignore report-uri, older ones use report-uri.
class CspReportTo
  HEADER = "content-security-policy"
  ENDPOINT = "#{ENV.fetch('APP_ORIGIN', 'https://localhost:8443')}/csp-reports"

  def initialize(app) = @app = app

  def call(env)
    status, headers, body = @app.call(env)
    if (csp = headers[HEADER]).present? && !csp.include?("report-to")
      headers[HEADER] = "#{csp}; report-to csp"
      headers["reporting-endpoints"] = %(csp="#{ENDPOINT}")
    end
    [status, headers, body]
  end
end
Rails.application.config.middleware.insert_before ActionDispatch::ContentSecurityPolicy::Middleware, CspReportTo
