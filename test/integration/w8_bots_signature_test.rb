require "test_helper"

# W8 bots: HMAC request signing (RequestSignature) through the real API stack.
class W8BotsSignatureTest < ActionDispatch::IntegrationTest
  teardown { BotGuard.reset! }   # no counters / IP blocks leak into later tests
  setup do
    BotGuard.reset!
    @m = merchant
    @key, @raw = ApiKey.issue!(merchant: @m, mode: "test")
    @secret = @key.enable_signing!
  end

  def body(amount = 150_00) = "amount=#{amount}&description=w8"

  def signed_post(body, secret: @secret, t: Time.now.to_i, nonce: SecureRandom.urlsafe_base64(18), path: api_v1_payment_intents_path, tamper: nil)
    sig = RequestSignature.header_for(secret, method: "POST", path:, body:, t:, nonce:)
    post path, params: tamper || body,
               headers: { "Authorization" => "Bearer #{@raw}", "Idempotency-Key" => SecureRandom.hex(8), "QasidPay-Signature" => sig,
                          "CONTENT_TYPE" => "application/x-www-form-urlencoded" }
    sig
  end

  test "a correctly signed request is accepted" do
    signed_post(body)
    assert_response :created
  end

  test "replay of the same signed request is refused (nonce cache)" do
    nonce = SecureRandom.urlsafe_base64(18)
    t = Time.now.to_i
    signed_post(body, nonce:, t:)
    assert_response :created
    signed_post(body, nonce:, t:)
    assert_response :unauthorized
    assert_equal "signature_replayed", response.parsed_body.dig("error", "code")
  end

  test "timestamp outside the 300 s window is refused (both directions)" do
    signed_post(body, t: Time.now.to_i - 301)
    assert_equal "signature_expired", response.parsed_body.dig("error", "code")
    signed_post(body, t: Time.now.to_i + 400)
    assert_equal "signature_expired", response.parsed_body.dig("error", "code")
    signed_post(body, t: Time.now.to_i - 290)
    assert_response :created
  end

  test "tampered body, wrong secret and malformed header are refused" do
    signed_post(body(150_00), tamper: body(9_999_00))
    assert_equal "signature_invalid", response.parsed_body.dig("error", "code")
    signed_post(body, secret: "qss_test_#{'x' * 40}")
    assert_equal "signature_invalid", response.parsed_body.dig("error", "code")
    post api_v1_payment_intents_path, params: body, headers: { "Authorization" => "Bearer #{@raw}", "Idempotency-Key" => "k1", "QasidPay-Signature" => "t=1,v1=zz" }
    assert_equal "signature_invalid", response.parsed_body.dig("error", "code")
    assert_equal 0, PaymentIntent.where(merchant: @m).count
  end

  test "a signature from another key's secret does not work for this key" do
    other, _raw2 = ApiKey.issue!(merchant: @m, mode: "test")
    signed_post(body, secret: other.enable_signing!)
    assert_equal "signature_invalid", response.parsed_body.dig("error", "code")
  end

  test "opt-in: unsigned requests pass until the key or the merchant requires signing" do
    plain = { "Authorization" => "Bearer #{@raw}", "Idempotency-Key" => SecureRandom.hex(8) }
    post api_v1_payment_intents_path, params: { amount: 100_00 }, headers: plain
    assert_response :created
    @m.update!(require_signed_requests: true)
    post api_v1_payment_intents_path, params: { amount: 100_00 }, headers: plain.merge("Idempotency-Key" => SecureRandom.hex(8))
    assert_response :unauthorized
    assert_equal "signature_required", response.parsed_body.dig("error", "code")
    get api_v1_payment_intents_path, headers: plain
    assert_response :unauthorized   # reads too: the leaked key alone is useless
  end

  test "query strings are part of the signature (canonical order)" do
    @key.update!(require_signature: true)
    sig = RequestSignature.header_for(@secret, method: "GET", path: api_v1_payment_intents_path, query: "status=succeeded&limit=2")
    get "#{api_v1_payment_intents_path}?limit=2&status=succeeded", headers: { "Authorization" => "Bearer #{@raw}", "QasidPay-Signature" => sig }
    assert_response :success
    sig = RequestSignature.header_for(@secret, method: "GET", path: api_v1_payment_intents_path, query: "limit=2")
    get "#{api_v1_payment_intents_path}?limit=100", headers: { "Authorization" => "Bearer #{@raw}", "QasidPay-Signature" => sig }
    assert_response :unauthorized
  end

  test "the nonce is single-use across parallel requests (real threads, DB nonce store)" do
    nonce = SecureRandom.urlsafe_base64(18)
    wins = 8.times.map { Thread.new { ActiveRecord::Base.connection_pool.with_connection { BotGuard.claim_once("sig:race", nonce, ttl: 10.minutes) } } }.map(&:value)
    assert_equal 1, wins.count(true)
  ensure
    BotNonce.where(scope: "sig:race").delete_all
  end
end
