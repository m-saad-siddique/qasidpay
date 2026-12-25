require "net/http"

# HTTP client for the partner bank (our sandbox bank simulator in Docker).
# Every outbound money call carries an Idempotency-Key = our transfer id, so a
# timeout + retry can never make the bank pay twice.
class BankClient
  class Error < StandardError; end
  BASE = ENV.fetch("BANK_URL", "http://banksim:4000")

  def self.post(path, body, idempotency_key:)
    uri = URI.join(BASE, path)
    req = Net::HTTP::Post.new(uri, "Content-Type" => "application/json", "Idempotency-Key" => idempotency_key,
                              "Authorization" => "Bearer #{api_key}")
    req.body = JSON.generate(body)
    call(uri, req)
  end

  def self.get(path)
    uri = URI.join(BASE, path)
    call(uri, Net::HTTP::Get.new(uri, "Authorization" => "Bearer #{api_key}"))
  end

  def self.call(uri, req)
    res = Net::HTTP.start(uri.host, uri.port, open_timeout: 2, read_timeout: 5) { |h| h.request(req) }
    raise Error, "bank #{res.code}: #{res.body.to_s[0, 200]}" unless res.is_a?(Net::HTTPSuccess)
    JSON.parse(res.body)
  rescue Timeout::Error, SystemCallError, IOError, SocketError => e
    raise Error, "bank unreachable: #{e.class}"
  end

  # Callbacks from the bank are signed:  X-Bank-Signature: t=<unix>,v1=<hex hmac>
  # HMAC-SHA256(secret, "<t>.<raw body>"). Reject old timestamps (replay attacks).
  TOLERANCE = 300

  # Rotation: during an overlap window the vault holds the new secret AND the
  # previous one (bin/vault-init rotate-bank-secret); a callback signed with
  # either is accepted, so the bank can switch over without dropping callbacks.
  def self.valid_signature?(header, raw_body, now: Time.now.to_i)
    pairs = header.to_s.split(",").map { |kv| kv.strip.split("=", 2) }
    t = pairs.find { |k, _| k == "t" }&.last.to_i
    sigs = pairs.select { |k, v| k == "v1" && v.present? }.map(&:last)
    return false if sigs.empty? || (now - t).abs > TOLERANCE
    webhook_secrets.any? do |secret|
      expected = OpenSSL::HMAC.hexdigest("SHA256", secret, "#{t}.#{raw_body}")
      sigs.any? { |s| ActiveSupport::SecurityUtils.secure_compare(expected, s) }
    end
  end

  def self.api_key = SecureBoot::Secrets.fetch("bank_api_key", dev: "bank_sandbox_key")

  def self.webhook_secrets
    [SecureBoot::Secrets.fetch("bank_webhook_secret", dev: "whsec_bank_sandbox"), SecureBoot::Secrets["bank_webhook_previous_secret"]].compact
  end
end
