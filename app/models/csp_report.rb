# Browser-reported Content-Security-Policy violations (report-to / report-uri).
# A spike means either an XSS attempt being blocked or our own code needing a fix.
class CspReport < ApplicationRecord
  RETENTION = 30.days
  MAX_STORED_PER_MINUTE = 300   # global cap on top of the per-IP throttle

  # Accepts both formats: legacy {"csp-report": {...}} and Reporting API [{type:"csp-violation", body:{...}}]
  def self.ingest!(payload, user_agent:)
    reports = payload.is_a?(Array) ? payload.select { |r| r.is_a?(Hash) && r["type"] == "csp-violation" }.map { |r| r["body"] } : [payload["csp-report"]]
    reports.compact.select { |r| r.is_a?(Hash) }.first(10).map do |r|
      create!(
        document_uri: clip(r["documentURL"] || r["document-uri"]),
        violated_directive: clip(r["effectiveDirective"] || r["violated-directive"] || r["effective-directive"], 120),
        blocked_uri: clip(r["blockedURL"] || r["blocked-uri"]),
        source_file: clip(r["sourceFile"] || r["source-file"]),
        line_number: (r["lineNumber"] || r["line-number"]).to_i,
        disposition: clip(r["disposition"], 20),
        user_agent: clip(user_agent),
        raw: r.slice(*%w[documentURL document-uri effectiveDirective violated-directive blockedURL blocked-uri sourceFile source-file lineNumber line-number disposition statusCode sample]).transform_values { |v| v.is_a?(String) ? v[0, 300] : v },
        created_at: Time.current)
    end
  end

  # URLs can carry tokens in their query string: keep scheme+host+path only.
  def self.clip(v, n = 250)
    s = v.to_s
    s = s.sub(/[?#].*\z/, "") if s.start_with?("http")
    s[0, n].presence
  end
end
