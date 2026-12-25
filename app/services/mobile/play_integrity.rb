require "net/http"

# W12: Google Play Integrity API, server side (developer.android.com/google/play/integrity/standard).
# The app gets a token for requestHash; we ask Google to decode it:
#   POST https://playintegrity.googleapis.com/v1/<package>:decodeIntegrityToken {integrity_token}
# authorised with an OAuth token from a service account (JWT bearer grant, RS256). The service
# account JSON lives in the vault (`play_integrity_service_account`); without it this returns
# :unconfigured and the sandbox verifier decides (no Google project exists locally).
module Mobile
  module PlayIntegrity
    SCOPE = "https://www.googleapis.com/auth/playintegrity"
    TOKEN_URL = "https://oauth2.googleapis.com/token"
    Result = Data.define(:status, :verdict, :reason, :details)   # status :ok | :failed | :unconfigured

    module_function

    def package = ENV.fetch("MOBILE_ANDROID_PACKAGE", "app.qasidpay.sandbox")

    def service_account
      raw = SecureBoot::Secrets["play_integrity_service_account"]
      raw.present? ? JSON.parse(raw) : nil
    rescue JSON::ParserError
      nil
    end

    def configured? = service_account.present?

    def verify(token, request_hash:)
      sa = service_account or return Result.new(status: :unconfigured, verdict: "unverified", reason: "no Play Integrity service account", details: {})
      payload = decode(token, sa)
      evaluate(payload, request_hash:)
    rescue StandardError => e
      Result.new(status: :failed, verdict: "unverified", reason: "decode failed (#{e.class.name.demodulize})", details: {})
    end

    # Pure function over Google's decoded payload (unit-tested with fixtures).
    def evaluate(payload, request_hash:)
      p = payload.fetch("tokenPayloadExternal", payload)
      req = p["requestDetails"] || {}
      app = p["appIntegrity"] || {}
      dev = Array(p.dig("deviceIntegrity", "deviceRecognitionVerdict"))
      lic = p.dig("accountDetails", "appLicensingVerdict")
      return Result.new(status: :failed, verdict: "failed", reason: "requestHash mismatch", details: req) unless req["requestHash"] == request_hash
      return Result.new(status: :failed, verdict: "failed", reason: "token for another package", details: req) unless req["requestPackageName"] == package
      return Result.new(status: :failed, verdict: "failed", reason: "token older than 5 minutes", details: req) if (Time.current.to_i * 1000 - req["timestampMillis"].to_i).abs > 300_000
      verdict = if app["appRecognitionVerdict"] != "PLAY_RECOGNIZED" then "failed"
                elsif dev.include?("MEETS_STRONG_INTEGRITY") then "strong"
                elsif dev.include?("MEETS_DEVICE_INTEGRITY") then "device"
                elsif dev.include?("MEETS_BASIC_INTEGRITY") then "basic"
                else "failed"
                end
      Result.new(status: :ok, verdict:, reason: nil, details: { app: app["appRecognitionVerdict"], device: dev, licensing: lic })
    end

    def decode(token, sa)
      uri = URI("https://playintegrity.googleapis.com/v1/#{package}:decodeIntegrityToken")
      req = Net::HTTP::Post.new(uri, "Content-Type" => "application/json", "Authorization" => "Bearer #{oauth_token(sa)}")
      req.body = JSON.generate(integrity_token: token.to_s)
      res = Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 3, read_timeout: 5) { _1.request(req) }
      raise "google #{res.code}" unless res.is_a?(Net::HTTPSuccess)
      JSON.parse(res.body)
    end

    def oauth_token(sa)
      now = Time.now.to_i
      assertion = JWT.encode({ iss: sa["client_email"], scope: SCOPE, aud: TOKEN_URL, iat: now, exp: now + 3600 },
                             OpenSSL::PKey::RSA.new(sa["private_key"]), "RS256")
      res = Net::HTTP.post_form(URI(TOKEN_URL), grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion:)
      raise "oauth #{res.code}" unless res.is_a?(Net::HTTPSuccess)
      JSON.parse(res.body).fetch("access_token")
    end
  end
end
