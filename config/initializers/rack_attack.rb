# Throttling / abuse protection at the Rack layer (before Rails does any work).
# Counters live in Redis so every Puma worker and every container shares them.
class Rack::Attack
  Rack::Attack.cache.store =
    if ENV["REDIS_URL"].present?
      ActiveSupport::Cache::RedisCacheStore.new(url: SecureBoot::RedisUrl.call, namespace: "rack-attack", pool: { size: 16, timeout: 1 })
    else
      ActiveSupport::Cache::MemoryStore.new
    end

  def self.limit(name, default) = ENV.fetch("THROTTLE_#{name.upcase}", default).to_i

  # 1. Credential stuffing: per IP, and per target email (slow distributed attacks)
  throttle("logins/ip", limit: limit(:login_ip, 20), period: 60) do |req|
    req.ip if req.post? && ["/session", "/api/v1/auth/token"].include?(req.path)
  end
  throttle("logins/email", limit: limit(:login_email, 5), period: 60) do |req|
    if req.post? && ["/session", "/api/v1/auth/token"].include?(req.path)
      v = req.params["email_address"] || req.params["email"]
      v = Array(v.is_a?(Hash) ? v.values : v).flatten.first unless v.is_a?(String)   # W8 appsec: email[]= shares the account's counter
      v.to_s.downcase.strip.presence
    end
  end

  # 2. API: per API key / per user token, per second (burst) and per minute (sustained)
  api_id = ->(req) { req.get_header("HTTP_AUTHORIZATION").to_s[/Bearer (.{12,})/, 1]&.then { |t| Digest::SHA256.hexdigest(t)[0, 16] } if req.path.start_with?("/api/") }
  throttle("api/key/second", limit: limit(:api_per_second, 50), period: 1, &api_id)
  throttle("api/key/minute", limit: limit(:api_per_minute, 1500), period: 60, &api_id)

  # 3. Money movement per user: a stolen token cannot drain a wallet in seconds
  throttle("transfers/user", limit: limit(:transfers_per_minute, 60), period: 60) do |req|
    api_id.call(req) if req.post? && req.path == "/api/v1/transfers"
  end

  # 4. Everything per IP (crude DoS guard; the edge/WAF does the heavy lifting)
  throttle("req/ip", limit: limit(:ip_per_minute, 20_000), period: 60) { |req| req.ip unless req.path == "/up" }

  # 4b. CSP reports are unauthenticated: per IP, cheap to refuse (W1)
  throttle("csp-reports/ip", limit: limit(:csp_reports_per_minute, 30), period: 60) do |req|
    req.ip if req.post? && req.path == "/csp-reports"
  end

  # 4c. passkey sign-in attempts per IP
  throttle("passkey-login/ip", limit: limit(:passkey_login_ip, 30), period: 60) do |req|
    req.ip if req.post? && req.path.start_with?("/passkey_session")
  end

  # 4d. W12 mobile API. Signed calls are counted per device (QP-Device; a forged id still lands in
  # its own bucket and fails the signature check), sign-ins per IP and per email, enrollment per IP,
  # the people lookup (directory harvesting) and biometric KYC (expensive, abusable) tightly.
  mobile_dev = ->(req) { req.get_header("HTTP_QP_DEVICE").to_s[0, 40].presence if req.path.start_with?("/api/v1/mobile/") }
  throttle("mobile/device/second", limit: limit(:mobile_per_second, 20), period: 1, &mobile_dev)
  throttle("mobile/device/minute", limit: limit(:mobile_per_minute, 600), period: 60, &mobile_dev)
  throttle("mobile/auth/ip", limit: limit(:mobile_auth_ip, 20), period: 60) do |req|
    req.ip if req.post? && (req.path.start_with?("/api/v1/mobile/auth/") || req.path == "/api/v1/mobile/devices")
  end
  throttle("mobile/auth/email", limit: limit(:mobile_auth_email, 5), period: 60) do |req|
    if req.post? && req.path == "/api/v1/mobile/auth/password" && req.content_length.to_i.between?(1, 4096)
      body = req.body.read.to_s
      req.body.rewind
      email = (JSON.parse(body)["email"] rescue nil) || req.params["email"]
      email.to_s.downcase.strip.presence
    end
  end
  throttle("mobile/people/device", limit: limit(:mobile_lookup_per_minute, 30), period: 60) do |req|
    mobile_dev.call(req) if req.path == "/api/v1/mobile/people/lookup"
  end
  throttle("mobile/kyc/device", limit: limit(:mobile_kyc_per_hour, 5), period: 3600) do |req|
    mobile_dev.call(req) if req.post? && req.path == "/api/v1/mobile/kyc"
  end

  # 5. Block obviously malicious probes
  # W8 bots: sources blocked by a tripped honeytoken (BotGuard.block!, shared in Redis, TTL)
  blocklist("bots/blocked") { |req| req.path != "/up" && BotGuard.blocked?(req.ip) }

  blocklist("probes") { |req| req.path =~ %r{/(wp-admin|wp-login|\.env|\.git|phpmyadmin)} }

  self.throttled_responder = lambda do |req|
    match = req.env["rack.attack.match_data"] || {}
    retry_after = (match[:period] || 60) - (Time.now.to_i % (match[:period] || 60))
    [429, { "content-type" => "application/json", "retry-after" => retry_after.to_s },
     [{ error: { type: "rate_limit_error", message: "Too many requests (#{req.env['rack.attack.matched']}). Retry after #{retry_after}s." } }.to_json]]
  end
end
