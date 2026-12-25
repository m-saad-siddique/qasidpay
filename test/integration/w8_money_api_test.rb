require "test_helper"

# W8 money red team (am-01..05, id-01): API amount/currency hygiene + idempotency scoping.
class W8MoneyApiTest < ActionDispatch::IntegrationTest
  setup do
    @m = merchant(fee_bps: 250)
    _, raw = ApiKey.issue!(merchant: @m, mode: "test")
    @mh = { "Authorization" => "Bearer #{raw}" }
    @a, @b, @to = user, user, user
    [@a, @b].each { fund(_1, 1_000_00, mode: "test") }
  end

  def utok(u) = { "Authorization" => "Bearer #{u.sessions.create!(ip_address: "t", user_agent: "t").signed_id(purpose: :api, expires_in: 1.hour)}" }
  def idem(h, key = SecureRandom.uuid) = h.merge("Idempotency-Key" => key)

  test "malformed amounts are 400 on every money endpoint and move nothing" do
    h = utok(@a)
    ["0x2710", "010000", "10_000", "1e4", " 10000", "+10000", "-10000", "100.5", "١٠٠٠٠", "9" * 20].each do |amt|
      post api_v1_transfers_path, params: { to: @to.email_address, amount: amt, mode: "test" }, headers: idem(h)
      assert_response :bad_request, amt
      post api_v1_payment_intents_path, params: { amount: amt }, headers: idem(@mh)
      assert_response :bad_request, amt
      post api_v1_payouts_path, params: { amount: amt }, headers: idem(@mh)
      assert_response :bad_request, amt
    end
    post api_v1_transfers_path, params: { to: @to.email_address, amount: "10000", mode: "test" }, headers: idem(h)
    assert_response :created
    assert_equal 1, Transfer.where(sender: @a).count
  end

  test "JSON amounts must be integers too" do
    post api_v1_payment_intents_path, params: { amount: 100.5 }.to_json, headers: idem(@mh).merge("Content-Type" => "application/json")
    assert_response :bad_request
    post api_v1_payment_intents_path, params: { amount: 10_000 }.to_json, headers: idem(@mh).merge("Content-Type" => "application/json")
    assert_response :created
  end

  test "a non-PKR currency is refused instead of being moved as PKR" do
    post api_v1_transfers_path, params: { to: @to.email_address, amount: "10000", mode: "test", currency: "USD" }, headers: idem(utok(@a))
    assert_response :bad_request
    assert_equal "currency_unsupported", response.parsed_body.dig("error", "code")
    post api_v1_payment_intents_path, params: { amount: "10000", currency: "pkr" }, headers: idem(@mh)
    assert_response :created
    assert_equal 0, Transfer.count
  end

  test "an idempotency key is per user: another user's key never replays their answer" do
    key = SecureRandom.uuid
    body = { to: @to.email_address, amount: "10000", mode: "test" }
    post api_v1_transfers_path, params: body, headers: idem(utok(@a), key)
    first = response.parsed_body["id"]
    post api_v1_transfers_path, params: body, headers: idem(utok(@b), key)
    assert_response :created
    assert_nil response.headers["Idempotent-Replayed"]
    refute_equal first, response.parsed_body["id"]
    assert_equal [900_00, 900_00], [@a.wallet("test").reload.balance_minor, @b.wallet("test").reload.balance_minor]
  end
  test "a lock timeout under contention is a retryable 429, and the same key works on retry" do
    c = user
    fund(c, 1_000_00, mode: "test")
    pi, = PaymentsService.create!(merchant: @m, mode: "test", amount_minor: 500_00)
    PaymentsService.confirm!(intent: pi, customer: c)
    key = SecureRandom.uuid
    orig = PaymentsService.method(:refund!)
    PaymentsService.define_singleton_method(:refund!) { |**| raise ActiveRecord::LockWaitTimeout, "canceling statement due to lock timeout" }
    begin
      post refund_api_v1_payment_intent_path(pi.public_id), headers: idem(@mh, key)
    ensure
      PaymentsService.define_singleton_method(:refund!, orig)
    end
    assert_response 429
    assert_equal ["lock_timeout", "1"], [response.parsed_body.dig("error", "code"), response.headers["Retry-After"]]
    post refund_api_v1_payment_intent_path(pi.public_id), headers: idem(@mh, key)
    assert_response :created
    assert_equal 1, pi.reload.refunds.count
  end
end
