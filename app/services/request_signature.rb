# W8 bots: per-request HMAC signatures for API clients (merchant servers).
#
# A bearer API key alone is a password sent with every request: whoever reads it once (a log,
# a proxy, a leaked CI variable, a screenshot) can replay or forge requests. With signing, each
# request also proves possession of a SECOND secret that never travels, and is bound to its
# method, path, query, body, time and a one-time nonce. Model: AWS SigV4 (canonical request +
# HMAC-SHA256 + time window) and Stripe/Adyen webhook signatures (t=...,v1=...).
#
#   QasidPay-Signature: t=<unix seconds>,n=<nonce>,v1=<hex HMAC-SHA256(signing_secret, string_to_sign)>
#
#   string_to_sign = "QP1-HMAC-SHA256\n" + t + "\n" + nonce + "\n" + METHOD + "\n" + path + "\n" +
#                    canonical_query + "\n" + hex(SHA-256(raw body))
#   canonical_query = query params sorted by name then value, RFC 3986 encoded, joined by "&"
#
# Server checks (in this order, cheapest first; nothing is written for a forged request):
#   1. header well formed, nonce 16-64 chars [A-Za-z0-9_-]
#   2. |now - t| <= 300 s                           (clock skew window, like SigV4's 5 minutes)
#   3. constant-time compare of the HMAC            (ActiveSupport::SecurityUtils.secure_compare)
#   4. nonce never seen for this key in the window  (Redis SET NX EX / bot_nonces table: all workers)
# Opt-in per key (Developers page: "Enable request signing" shows the secret once); a merchant can
# then switch on "Require signed requests" and every key of theirs must sign.
module RequestSignature
  HEADER = "QasidPay-Signature"
  ALGO = "QP1-HMAC-SHA256"
  WINDOW = 300                     # seconds either side
  NONCE = /\A[A-Za-z0-9_-]{16,64}\z/
  Result = Data.define(:ok, :code, :message)
  OK = Result.new(ok: true, code: nil, message: nil)

  module_function

  def canonical_query(qs)
    URI.decode_www_form(qs.to_s).sort.map { |k, v| "#{escape(k)}=#{escape(v)}" }.join("&")
  rescue ArgumentError
    qs.to_s
  end

  def escape(s) = ERB::Util.url_encode(s.to_s)

  def string_to_sign(t:, nonce:, method:, path:, query:, body:)
    [ALGO, t.to_s, nonce, method.to_s.upcase, path, canonical_query(query), OpenSSL::Digest::SHA256.hexdigest(body.to_s)].join("\n")
  end

  def sign(secret, **parts) = OpenSSL::HMAC.hexdigest("SHA256", secret, string_to_sign(**parts))

  # Client side (tests, red-team harness, docs example): the header value for one request.
  def header_for(secret, method:, path:, query: "", body: "", t: Time.now.to_i, nonce: SecureRandom.urlsafe_base64(18))
    "t=#{t},n=#{nonce},v1=#{sign(secret, t:, nonce:, method:, path:, query:, body:)}"
  end

  def parse(value)
    parts = value.to_s.split(",").filter_map { _1.strip.split("=", 2) if _1.include?("=") }.to_h
    [parts["t"], parts["n"], parts["v1"]]
  end

  def refuse(code, msg) = Result.new(ok: false, code:, message: msg)

  def verify(request, api_key, now: Time.now.to_i)
    value = request.headers[HEADER]
    return refuse("signature_required", "This API key must sign requests (#{HEADER} header)") if value.blank?
    secret = api_key.signing_secret
    return refuse("signature_not_enabled", "Request signing is not enabled for this key") if secret.blank?
    t, nonce, mac = parse(value)
    return refuse("signature_invalid", "Malformed #{HEADER} header") unless t.to_s.match?(/\A\d{9,11}\z/) && nonce.to_s.match?(NONCE) && mac.to_s.match?(/\A\h{64}\z/)
    return refuse("signature_expired", "Signature timestamp outside the #{WINDOW} s window") if (now - t.to_i).abs > WINDOW
    expect = sign(secret, t:, nonce:, method: request.request_method, path: request.path, query: request.query_string, body: request.raw_post)
    return refuse("signature_invalid", "Signature does not match") unless ActiveSupport::SecurityUtils.secure_compare(expect, mac.downcase)
    return refuse("signature_replayed", "Nonce already used") unless BotGuard.claim_once("sig:#{api_key.id}", nonce, ttl: (2 * WINDOW).seconds)
    OK
  end
end
