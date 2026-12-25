require "test_helper"
require_relative "../support/mobile_test_client"

# W12: every app feature over the signed API.
class W12MobileFeaturesTest < ActionDispatch::IntegrationTest
  include MobileTestClient

  setup do
    @u = user("Ayesha Mobile")
    @bilal = user("Bilal Mobile")
    fund(@u, 30_000_00)
    @phone = enroll_phone(@u)
    MobileDevice.where(public_id: @phone.device_id).update_all(cooling_off_until: nil)
  end

  def code = response.parsed_body.dig("error", "code")

  test "config is public; home has ETag; activity pages with a cursor" do
    get "/api/v1/mobile/config"
    assert_equal "QP-SIG-1", response.parsed_body.dig("signing", "version")
    signed(:get, @phone, "/api/v1/mobile/home")
    etag = response.headers["ETag"]
    assert etag.present?
    assert_match(/no-cache/, response.headers["Cache-Control"])
    assert_match(/private/, response.headers["Cache-Control"])
    get "/api/v1/mobile/home", headers: @phone.headers("GET", "/api/v1/mobile/home").merge("If-None-Match" => etag)
    assert_response :not_modified
    signed(:post, @phone, "/api/v1/mobile/transfers", { to: @bilal.handle, amount_minor: 100_00 }, idem: SecureRandom.uuid)
    get "/api/v1/mobile/home", headers: @phone.headers("GET", "/api/v1/mobile/home").merge("If-None-Match" => etag)
    assert_response :success, "money moved => new ETag"
    assert_equal(-100_00, response.parsed_body["activity"].first["amount_minor"])
    signed(:get, @phone, "/api/v1/mobile/activity?limit=1")
    page = response.parsed_body
    assert_equal [1, true], [page["data"].size, page["has_more"]]
    signed(:get, @phone, "/api/v1/mobile/activity?limit=5&starting_after=#{page['data'].first['id']}")
    assert_equal 30_000_00, response.parsed_body["data"].first["amount_minor"]
  end

  test "transfer is idempotent: the same key moves money once" do
    key = SecureRandom.uuid
    2.times { signed(:post, @phone, "/api/v1/mobile/transfers", { to: @bilal.handle, amount_minor: 250_00 }, idem: key) }
    assert_equal "true", response.headers["Idempotent-Replayed"]
    assert_equal 250_00, @bilal.wallet.reload.balance_minor
    signed(:post, @phone, "/api/v1/mobile/transfers", { to: @bilal.handle, amount_minor: 250_00 })
    assert_response :bad_request, "Idempotency-Key is required"
  end

  test "people lookup is exact; QR resolve + pay a merchant; receive QR with a signed amount" do
    signed(:get, @phone, "/api/v1/mobile/people/lookup?q=@#{@bilal.handle}")
    assert_equal @bilal.handle, response.parsed_body["handle"]
    signed(:get, @phone, "/api/v1/mobile/people/lookup?q=#{@bilal.handle[0, 3]}")
    assert_response :not_found

    m = merchant(fee_bps: 0)
    signed(:post, @phone, "/api/v1/mobile/qr/resolve", { payload: "https://localhost:8443/m/#{m.public_id}" })
    assert_equal ["merchant", "Chai Corner"], response.parsed_body.values_at("type", "name")
    signed(:post, @phone, "/api/v1/mobile/qr/resolve", { payload: "https://evil.example/m/#{m.public_id}" })
    assert_equal "unknown_qr", code
    signed(:post, @phone, "/api/v1/mobile/qr/pay", { merchant_id: m.public_id, amount_minor: 350_00 }, idem: SecureRandom.uuid)
    assert_response :created, response.body
    assert_equal "succeeded", response.parsed_body["status"]

    path = "/api/v1/mobile/receive?amount_minor=120000&note=lunch"
    signed(:get, phone_b = enroll_phone(@bilal), path)
    payload = response.parsed_body["payload"]
    assert_match %r{/to/#{@bilal.handle}\?a=}, payload
    signed(:post, @phone, "/api/v1/mobile/qr/resolve", { payload: })
    assert_equal ["user", 1_200_00, "lunch"], response.parsed_body.values_at("type", "amount_minor", "note")
    assert phone_b
    # the signed QR amount is enforced by the server, not only by the app UI
    token = response.parsed_body["signed_amount"]
    signed(:post, @phone, "/api/v1/mobile/transfers", { to: @bilal.handle, amount_minor: 1_300_00, signed_amount: token }, idem: SecureRandom.uuid)
    assert_equal [422, "signed_amount_mismatch"], [response.status, code]
    signed(:post, @phone, "/api/v1/mobile/transfers", { to: @bilal.handle, amount_minor: 1_200_00, signed_amount: token }, idem: SecureRandom.uuid)
    assert_response :created, response.body
  end

  test "requests: create, list, pay with presence above the threshold, decline" do
    bphone = enroll_phone(@bilal)
    MobileDevice.where(public_id: bphone.device_id).update_all(cooling_off_until: nil)
    signed(:post, bphone, "/api/v1/mobile/requests", { amount_minor: 12_000_00, from: @u.handle, note: "rent" })
    assert_response :created
    token = response.parsed_body["token"]
    signed(:get, @phone, "/api/v1/mobile/requests")
    assert_equal [token], response.parsed_body["incoming"].map { _1["token"] }
    signed(:post, bphone, "/api/v1/mobile/requests/#{token}/pay", {}, idem: SecureRandom.uuid, presence: true)
    assert_response :not_found, "you cannot pay your own request"
    key = SecureRandom.uuid
    signed(:post, @phone, "/api/v1/mobile/requests/#{token}/pay", {}, idem: key)
    assert_equal "presence_required", code
    signed(:post, @phone, "/api/v1/mobile/requests/#{token}/pay", {}, idem: key, presence: true)
    assert_response :created, response.body
    assert_equal "paid", PaymentRequest.find_by(token:).status

    signed(:post, bphone, "/api/v1/mobile/requests", { amount_minor: 100_00, from: @u.handle })
    t2 = response.parsed_body["token"]
    signed(:post, @phone, "/api/v1/mobile/requests/#{t2}/decline", {})
    assert_equal "declined", response.parsed_body["status"]
  end

  test "cards: list, freeze, unfreeze needs presence, raising the limit needs presence, lowering does not" do
    card = Card.issue!(@u, "live")
    signed(:get, @phone, "/api/v1/mobile/cards")
    assert_equal ["card_#{card.id}"], response.parsed_body["data"].map { _1["id"] }
    refute response.parsed_body.to_json.include?(card.pan), "list never carries the PAN"
    base = "/api/v1/mobile/cards/card_#{card.id}"
    signed(:post, @phone, "#{base}/freeze", {})
    assert_equal "frozen", response.parsed_body["status"]
    signed(:post, @phone, "#{base}/unfreeze", {})
    assert_equal "presence_required", code
    signed(:post, @phone, "#{base}/unfreeze", {}, presence: true)
    assert_equal "active", response.parsed_body["status"]
    signed(:patch, @phone, base, { daily_limit_minor: 10_00 })
    assert_equal 10_00, response.parsed_body["daily_limit_minor"]
    signed(:patch, @phone, base, { daily_limit_minor: 500_000_00 })
    assert_equal "presence_required", code
    signed(:patch, @phone, base, { online_enabled: false })
    assert_equal false, response.parsed_body["online_enabled"]
    signed(:patch, @phone, base, { online_enabled: true })
    assert_equal "presence_required", code
  end

  test "notifications (ETag) + read_all; sandbox push inbox" do
    Notification.notify!(@u, "payment", "Rs 1 from Test")
    signed(:get, @phone, "/api/v1/mobile/notifications")
    assert_operator response.parsed_body["unread"], :>=, 1
    signed(:post, @phone, "/api/v1/mobile/notifications/read_all", {})
    assert_operator response.parsed_body["marked"], :>=, 1
    Mobile::Push.sweep!(grace: 0.seconds)
    signed(:get, @phone, "/api/v1/mobile/push/inbox")
    assert response.parsed_body["data"].any? { _1["title"] == "Rs 1 from Test" }
    signed(:post, @phone, "/api/v1/mobile/push", { provider: "fcm", token: "fcm-device-token" })
    assert_equal "fcm", MobileDevice.find_by!(public_id: @phone.device_id).push_provider
  end

  test "statement JSON + streamed PDF" do
    signed(:post, @phone, "/api/v1/mobile/transfers", { to: @bilal.handle, amount_minor: 1_000_00 }, idem: SecureRandom.uuid)
    month = Date.current.strftime("%Y-%m")
    signed(:get, @phone, "/api/v1/mobile/statements?month=#{month}")
    st = response.parsed_body
    assert_equal [0, 30_000_00, 1_000_00, 29_000_00], st.values_at("opening_minor", "money_in_minor", "money_out_minor", "closing_minor")
    assert_equal 29_000_00, st["rows"].last["balance_minor"]
    signed(:get, @phone, "/api/v1/mobile/statements/pdf?month=#{month}")
    assert_equal "application/pdf", response.media_type
    assert response.body.start_with?("%PDF")
  end

  def jpeg = Base64.strict_encode64("\xFF\xD8\xFF\xE0".b + SecureRandom.random_bytes(200))

  def kyc!(phone, cnic:, bvs:, passed: nil)
    signed(:get, phone, "/api/v1/mobile/kyc")
    live = response.parsed_body["liveness"]
    body = { identity: { full_name: "Hamza Test", father_name: "Ali", cnic:, date_of_birth: "1990-01-01", address: "Lahore", occupation: "Engineer", source_of_funds: "Salary" },
             liveness_session: live["session"],
             biometrics: { selfie_jpeg_b64: jpeg, document_front_jpeg_b64: jpeg, liveness: { passed: passed || live["challenges"], score: 0.93, detector: "mlkit-face", face_count: 1 } } }
    seen = []
    stub_singleton(BankClient, :post, lambda { |path, b, idempotency_key:|
      case path
      when "/v1/nadra/verisys" then { "found" => true, "score" => 95, "ref" => "VS1" }
      when "/v1/nadra/bvs"
        seen << b
        bvs
      end
    }) { signed(:post, phone, "/api/v1/mobile/kyc", body, presence: true) }
    @bvs_request = seen.last
    response.parsed_body
  end

  test "biometric KYC: verified BVS goes to the ops queue; a face mismatch is rejected; images never stored" do
    hamza = user("Hamza Test", tier: 1)
    ph = enroll_phone(hamza)
    res = kyc!(ph, cnic: "35202-1234567-1", bvs: { "verdict" => "verified", "match_score" => 96, "ref" => "BVS1" })
    assert_response :created, res.to_json
    assert_equal ["pending_review", "verified", 96, 93], res["application"].values_at("status", "bvs_status", "bvs_score", "liveness_score")
    assert_match(/\A\h{64}\z/, @bvs_request[:selfie_sha256])
    refute KycApplication.column_names.any? { _1.include?("jpeg") }, "only hashes are stored"
    app = hamza.kyc_applications.last
    assert app.selfie_sha256.present?

    app.update_columns(status: "rejected")
    res = kyc!(ph, cnic: "35202-1238888-8", bvs: { "verdict" => "face_mismatch", "match_score" => 30, "ref" => "BVS2" })
    assert_equal ["rejected", "face_mismatch"], res["application"].values_at("status", "bvs_status")

    hamza.kyc_applications.update_all(status: "rejected")
    signed(:get, ph, "/api/v1/mobile/kyc")
    sess = response.parsed_body.dig("liveness", "session")
    body = { identity: { full_name: "Hamza Test", cnic: "35202-1234567-1", date_of_birth: "1990-01-01" }, liveness_session: sess, biometrics: { selfie_jpeg_b64: jpeg, document_front_jpeg_b64: jpeg } }
    signed(:post, ph, "/api/v1/mobile/kyc", body)
    assert_equal "presence_required", code
  end

  test "home stays within its query budget (no N+1)" do
    5.times { |i| Card.issue!(@u, "live", label: "c#{i}") if i < 3 }
    3.times { signed(:post, @phone, "/api/v1/mobile/transfers", { to: @bilal.handle, amount_minor: 100_00 }, idem: SecureRandom.uuid) }
    count = 0
    cb = ->(*, payload) { count += 1 unless payload[:name] == "SCHEMA" || payload[:cached] }
    ActiveSupport::Notifications.subscribed(cb, "sql.active_record") { signed(:get, @phone, "/api/v1/mobile/home") }
    assert_response :success
    assert_operator count, :<=, 30, "home took #{count} queries"
  end
end
