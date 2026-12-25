# Receives Content-Security-Policy violation reports from browsers
# (Reporting API "report-to" and legacy "report-uri"). Unauthenticated by nature,
# so: tiny body limit, strict parsing, per-IP throttle (Rack::Attack) and a
# global per-minute cap, URLs stripped of query strings before storage.
class CspReportsController < ActionController::API
  MAX_BODY = 16 * 1024
  TYPES = %w[application/csp-report application/reports+json application/json].freeze

  def create
    return head(:content_too_large) if request.content_length.to_i > MAX_BODY
    return head(:unsupported_media_type) unless TYPES.include?(request.media_type)
    body = request.body.read(MAX_BODY + 1)
    return head(:content_too_large) if body.bytesize > MAX_BODY
    if CspReport.where("created_at > ?", 1.minute.ago).count < CspReport::MAX_STORED_PER_MINUTE
      CspReport.ingest!(JSON.parse(body), user_agent: request.user_agent)
    end
    head :no_content
  rescue JSON::ParserError, TypeError, NoMethodError
    head :bad_request
  end
end
