require "test_helper"

class W4ApiTest < ActionDispatch::IntegrationTest
  setup do
    @m = merchant(fee_bps: 0)
    _, @raw = ApiKey.issue!(merchant: @m, mode: "test")
    @h = { "Authorization" => "Bearer #{@raw}" }
  end

  def idem = @h.merge("Idempotency-Key" => SecureRandom.uuid)

  test "manual capture over the API, with version header and has_more pagination" do
    c = user
    fund(c, 5_000_00, mode: "test")
    post api_v1_payment_intents_path, params: { amount: 2_000_00, capture_method: "manual" }, headers: idem
    assert_response :created
    assert_equal "2026-12-19", response.headers["QasidPay-Version"]
    pi = PaymentIntent.find_by!(public_id: response.parsed_body["id"])
    PaymentsService.confirm!(intent: pi, customer: c)
    post capture_api_v1_payment_intent_path(pi.public_id), params: { amount_to_capture: 1_200_00 }, headers: idem
    assert_response :success
    assert_equal ["succeeded", 1_200_00], response.parsed_body.values_at("status", "amount")
    3.times { post api_v1_payment_intents_path, params: { amount: 100_00 }, headers: idem }
    get api_v1_payment_intents_path(limit: 2), headers: @h
    assert_equal [2, true], [response.parsed_body["data"].size, response.parsed_body["has_more"]]
  end

  test "unknown API version is refused" do
    get api_v1_payment_intents_path, headers: @h.merge("QasidPay-Version" => "2019-01-01")
    assert_response :bad_request
  end

  test "payment links, invoices, plans, disputes, accounts, events + replay" do
    post api_v1_payment_links_path, params: { description: "Tee", amount: 1_500_00, max_uses: 1 }, headers: idem
    assert_response :created
    link = response.parsed_body
    assert_equal ["payment_link", true, true], link.values_at("object", "single_use", "active")
    patch api_v1_payment_link_path(link["id"]), params: { active: false }, headers: @h
    assert_equal "inactive", response.parsed_body["status"]

    post api_v1_invoices_path, params: { lines: [{ description: "Logo", amount: 5_000_00 }], due_date: (Date.current + 7).iso8601, customer_email: "a@b.pk" }, headers: idem
    assert_response :created
    assert_equal 5_000_00, response.parsed_body["amount"]

    post api_v1_plans_path, params: { name: "Pro", amount: 999_00, interval: "month" }, headers: idem
    plan_id = response.parsed_body["id"]
    get api_v1_plan_path(plan_id), headers: @h
    assert_match "/s/#{plan_id}", response.parsed_body["subscribe_url"]

    post api_v1_accounts_path, params: { name: "Seller One" }, headers: idem
    assert_equal "connected", response.parsed_body["type"]

    get api_v1_events_path(type: "invoice.finalized"), headers: @h
    ev = response.parsed_body["data"].first
    assert_equal "invoice.finalized", ev["type"]
    post replay_api_v1_event_path(ev["id"]), headers: @h
    assert_response :accepted
  end

  test "money-moving POSTs require an Idempotency-Key; other merchants' objects are invisible" do
    post api_v1_payment_links_path, params: { description: "x" }, headers: @h
    assert_response :bad_request
    other = merchant
    link = other.payment_links.create!(mode: "test", description: "theirs")
    get api_v1_payment_link_path(link.public_id), headers: @h
    assert_response :not_found
  end

  test "OpenAPI document is valid 3.1 and every documented path is routed" do
    get api_v1_openapi_path
    doc = response.parsed_body
    assert_equal "3.1.0", doc["openapi"]
    doc["paths"].each do |path, ops|
      ops.each_key do |verb|
        recognized = Rails.application.routes.recognize_path("/api/v1#{path.gsub('{id}', 'x_1')}", method: verb) rescue nil
        assert recognized, "#{verb.upcase} #{path} is documented but not routed"
      end
    end
  end
end
