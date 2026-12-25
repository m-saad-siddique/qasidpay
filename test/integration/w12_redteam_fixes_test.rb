require "test_helper"
require "webauthn/fake_client"
require_relative "../support/mobile_test_client"

# W12 fixes for the three W8 red-team findings (docs/upgrade/W8-redteam.md "Open items"):
#   1. passkey sign-in: malformed credential_json was a 500 (fuzz fz-06) -> clean 4xx, API error shape
#   2. refresh race grace: bounded, audited 409 for the device's own race; every leak/replay revokes
#   3. mobile money-out passes a BehaviourRisk context (step-up -> presence, block -> 403)
class W12RedteamFixesTest < ActionDispatch::IntegrationTest
  include MobileTestClient

  ORIGIN = ENV.fetch("APP_ORIGIN", "https://localhost:8443")
  JSON_HEADERS = { "Content-Type" => "application/json" }.freeze

  setup do
    BotGuard.reset!
    @u = user("Ayesha Fix")
    @u.update_columns(created_at: 60.days.ago)
    fund(@u, 50_000_00)
  end
  teardown { BotGuard.reset! }

  def code = response.parsed_body.dig("error", "code")

  def assert_api_error(status_range, label)
    assert_includes status_range, response.status, "#{label}: #{response.status} #{response.body[0, 200]}"
    err = response.parsed_body["error"]
    assert err.is_a?(Hash) && err["type"].present? && err["message"].present? && err["request_id"].present?, "#{label}: standard error shape, got #{response.body[0, 200]}"
  end

  # ---------------------------------------------------------------- 1. passkey fuzz (fz-06)

  def register_passkey!(client)
    post session_path, params: { email_address: @u.email_address, password: "correct horse battery" }
    post options_passkeys_path, as: :json
    cred = client.create(challenge: response.parsed_body["challenge"], user_verified: true)
    post passkeys_path, params: { credential: cred, nickname: "Fuzz key" }, as: :json
    assert_response :success, response.body
    delete session_path
  end

  def passkey_options!
    Rack::Attack.reset!   # the sign-in throttle (20/min per IP) is not what this test is about
    post "/api/v1/mobile/auth/passkey/options", headers: JSON_HEADERS
    assert_response :success
    response.parsed_body
  end

  def post_passkey(state, credential_json)
    post "/api/v1/mobile/auth/passkey", params: { passkey_state: state, credential_json: }.to_json, headers: JSON_HEADERS
  end

  test "passkey sign-in fuzz: malformed credential_json never gives a 5xx, always the API error shape" do
    client = WebAuthn::FakeClient.new(ORIGIN)
    register_passkey!(client)
    opts = passkey_options!
    good = client.get(challenge: opts.dig("request_json", "challenge"), user_verified: true)

    shapes = ["[]", "[1,2]", "1", "\"x\"", "null", "true", "{", "{}", "x" * 20_000, "[" * 50 + "]" * 50,
              [], [1, "a"], 7, true, nil, "", { "id" => [] }, { "response" => "x" },
              good.merge("response" => "not an object"), good.merge("response" => []), good.merge("response" => { "clientDataJSON" => 1 }),
              good.merge("id" => 5), good.merge("rawId" => { "a" => 1 }), good.merge("type" => nil),
              good.merge("clientExtensionResults" => "x"), good.merge("authenticatorAttachment" => [1]),
              good.merge("response" => good["response"].merge("userHandle" => { "x" => 1 }))]
    # well-formed shape, garbage content: bad base64url, clientDataJSON not JSON, authenticatorData
    # not CBOR / too short, signature not DER, unknown credential id, wrong type
    b64 = ->(s) { Base64.urlsafe_encode64(s, padding: false) }
    resp = good["response"]
    shapes += [good.merge("rawId" => "***", "id" => "***"),
               good.merge("response" => resp.merge("clientDataJSON" => "@@@@")),
               good.merge("response" => resp.merge("clientDataJSON" => b64.("not json"))),
               good.merge("response" => resp.merge("clientDataJSON" => b64.("[1]"))),
               good.merge("response" => resp.merge("authenticatorData" => b64.("\x00" * 3))),
               good.merge("response" => resp.merge("authenticatorData" => "%%%")),
               good.merge("response" => resp.merge("signature" => b64.("not a DER signature"))),
               good.merge("response" => resp.merge("userHandle" => b64.("someone else"))),
               good.merge("id" => b64.(SecureRandom.random_bytes(32)), "rawId" => b64.(SecureRandom.random_bytes(32))),
               good.merge("type" => "password")]
    rng = Random.new(Integer(ENV.fetch("SEED", 12_345)))
    20.times do   # random byte flips inside each field
      field = %w[clientDataJSON authenticatorData signature].sample(random: rng)
      bytes = resp[field].dup
      3.times { bytes[rng.rand(bytes.size)] = (("A".."Z").to_a + ("a".."z").to_a + %w[- _ = + /]).sample(random: rng) }
      shapes << good.merge("response" => resp.merge(field => bytes))
    end

    shapes.each_with_index do |shape, i|
      state = passkey_options!["passkey_state"]   # fresh, single-use state each time
      payload = shape.is_a?(Hash) ? shape.to_json : shape   # objects also go as the JSON string the app sends
      post_passkey(state, payload)
      assert_api_error(400..499, "case #{i} (string)")
      next unless shape.is_a?(Hash) || shape.is_a?(Array)
      post_passkey(passkey_options!["passkey_state"], shape)   # and as a raw JSON value
      assert_api_error(400..499, "case #{i} (raw)")
    end
    post "/api/v1/mobile/auth/passkey", params: { passkey_state: { "a" => 1 }, credential_json: good.to_json }.to_json, headers: JSON_HEADERS
    assert_api_error(400..499, "passkey_state as an object")

    # control: the untouched assertion still signs in (the shape check refuses nothing real)
    post_passkey(opts["passkey_state"], good.to_json)
    assert_response :success, response.body
    assert response.parsed_body["enrollment_token"].present?
  end

  # ---------------------------------------------------------------- 2. refresh race grace

  def refresh(phone, raw, **opts) = signed(:post, phone, "/api/v1/mobile/token/refresh", { refresh_token: raw }, token: nil, **opts)
  def device_of(phone) = MobileDevice.find_by!(public_id: phone.device_id)

  test "race grace: the device's own parallel refresh is a 409 that locks nobody out; the app then rotates the successor" do
    phone = enroll_phone(@u)
    old = phone.refresh_token
    refresh(phone, old)
    assert_response :success
    winner = response.parsed_body
    refresh(phone, old)   # the loser of the race, same device, within RACE_GRACE
    assert_equal [409, "refresh_conflict"], [response.status, code]
    assert_equal "active", device_of(phone).status
    assert AuditLog.where(action: "mobile.refresh_race").exists?
    # the app (rotateWithRaceRetry) picks up the winner's successor and rotates it: still signed in
    refresh(phone, winner["refresh_token"])
    assert_response :success, response.body
    phone.access_token = response.parsed_body["access_token"]
    signed(:get, phone, "/api/v1/mobile/home")
    assert_response :success
    assert_equal "active", device_of(phone).status
  end

  test "race grace is bounded: a third presentation of the same used token within the grace is theft and revokes" do
    phone = enroll_phone(@u)
    old = phone.refresh_token
    refresh(phone, old)
    assert_response :success
    Mobile::TokenService::RACE_MAX_LOSERS.times do
      refresh(phone, old)
      assert_equal "refresh_conflict", code
    end
    refresh(phone, old)
    assert_equal [401, "refresh_token_reused"], [response.status, code]
    d = device_of(phone)
    assert_equal ["revoked", "refresh_token_reuse"], [d.status, d.revoked_reason]
    assert MobileRefreshToken.where(family: d.token_family, revoked_at: nil).none?
    assert RiskAlert.where(user: @u, rule: "refresh_token_reuse").exists?
  end

  test "race grace never covers a replay once the successor was used, nor after the grace" do
    phone = enroll_phone(@u)
    old = phone.refresh_token
    refresh(phone, old)
    nxt = response.parsed_body["refresh_token"]
    refresh(phone, nxt)   # the app moved on
    assert_response :success
    refresh(phone, old)   # still inside 2 s, but the successor is used => copied token
    assert_equal "refresh_token_reused", code
    assert_equal "revoked", device_of(phone).status

    phone2 = enroll_phone(@u)
    old2 = phone2.refresh_token
    refresh(phone2, old2)
    travel Mobile::TokenService::RACE_GRACE + 1.second
    refresh(phone2, old2)
    assert_equal "refresh_token_reused", code
    assert_equal "revoked", device_of(phone2).status
  end

  test "a live refresh token presented without its device's signature (copied off the phone) revokes the device" do
    phone = enroll_phone(@u)
    thief = MobileTestClient::Phone.new
    thief.device_id = phone.device_id   # claims to be the phone, signs with its own key
    refresh(thief, phone.refresh_token)
    assert_equal [401, "signature_invalid"], [response.status, code], "the answer is unchanged"
    assert_equal ["revoked", "refresh_token_reuse"], device_of(phone).slice(:status, :revoked_reason).values

    phone2 = enroll_phone(@u)
    thief.device_id = "mdev_#{SecureRandom.hex(8)}"   # an unknown device id
    refresh(thief, phone2.refresh_token)
    assert_equal "device_unknown", code
    assert_equal "revoked", device_of(phone2).status
  end

  test "clock skew and a transport retry of the same bytes do NOT count as a leak (no lock-out of a real phone)" do
    phone = enroll_phone(@u)
    refresh(phone, phone.refresh_token, ts: Time.now.to_i - 600)
    assert_equal "timestamp_skew", code
    nonce = SecureRandom.urlsafe_base64(18)
    refresh(phone, phone.refresh_token, nonce:)
    assert_response :success
    refresh(phone, phone.refresh_token, nonce:)   # byte-identical retry
    assert_equal "nonce_replayed", code
    assert_equal "active", device_of(phone).status
  end

  # ---------------------------------------------------------------- 3. behaviour risk on mobile money-out

  def ready_phone(user = @u)
    phone = enroll_phone(user)
    MobileDevice.where(public_id: phone.device_id).update_all(cooling_off_until: nil)   # isolate the behaviour score from the cool-off
    phone
  end

  def aged(name) = user(name).tap { _1.update_columns(created_at: 60.days.ago) }

  test "mobile transfer: new phone + new payee needs a step-up, answered by the presence signature with the SAME key" do
    phone = ready_phone
    mule = user("Fresh Payee")
    body = { to: mule.handle, amount_minor: 5_000_00 }   # below the Rs 10,000 presence threshold
    key = SecureRandom.uuid
    BotGuard.with_enforcement do
      signed(:post, phone, "/api/v1/mobile/transfers", body, idem: key)
      assert_equal [403, "presence_required"], [response.status, code]
      assert_not response.body.include?("new_payee"), "the score's reasons stay server-side"
      assert_nil Transfer.find_by(sender: @u, recipient: mule)
      assert_nil IdempotencyKey.find_by(key:), "a step-up is not stored as the key's answer"
      signed(:post, phone, "/api/v1/mobile/transfers", body, idem: key, presence: true)
      assert_response :created, response.body
      signed(:post, phone, "/api/v1/mobile/transfers", body, idem: key, presence: true)
      assert_equal "true", response.headers["Idempotent-Replayed"]
    end
    assert_equal 1, Transfer.where(sender: @u, recipient: mule).count
  end

  test "mobile transfer: a known payee with the usual amount is not challenged (no friction for the owner)" do
    phone = ready_phone
    friend = aged("Friend")
    2.times { Transfer.create!(public_id: Transfer.new_public_id, sender: @u, recipient: friend, amount_minor: 1_000_00, mode: "live", status: "completed", created_at: 3.days.ago) }
    BotGuard.with_enforcement do
      signed(:post, phone, "/api/v1/mobile/transfers", { to: friend.handle, amount_minor: 1_200_00 }, idem: SecureRandom.uuid)
    end
    assert_response :created, response.body
  end

  test "mobile transfer: a cash-out pattern scoring >= 75 is blocked with 403 risk_blocked, an alert and a case" do
    phone = ready_phone
    hub = user("Collector")
    2.times { |i| Transfer.create!(public_id: Transfer.new_public_id, sender: @u, recipient: aged("New #{i}"), amount_minor: 1_000_00, mode: "live", status: "completed", created_at: 20.minutes.ago) }
    3.times { |i| Transfer.create!(public_id: Transfer.new_public_id, sender: aged("Payer #{i}"), recipient: hub, amount_minor: 3_000_00, mode: "live", status: "completed") }
    key = SecureRandom.uuid
    body = { to: hub.handle, amount_minor: 3_000_00 }
    BotGuard.with_enforcement do
      signed(:post, phone, "/api/v1/mobile/transfers", body, idem: key)
      assert_equal [403, "risk_blocked"], [response.status, code]
      signed(:post, phone, "/api/v1/mobile/transfers", body, idem: key)
      assert_equal [403, "true"], [response.status, response.headers["Idempotent-Replayed"]], "a block is final for that key"
    end
    alert = RiskAlert.where(user: @u, rule: "behaviour").last
    assert_equal "blocked", alert.decision
    assert alert.risk_case_id
    assert_includes alert.details["reasons"], "new_device"
    assert_nil Transfer.find_by(sender: @u, recipient: hub)
  end

  test "paying a request from the app is scored too (step-up -> presence)" do
    phone = ready_phone
    asker = user("Asker")
    req = RequestsService.create!(requester: asker, amount_minor: 4_000_00, mode: "live", payer_handle: @u.handle)
    BotGuard.with_enforcement do
      signed(:post, phone, "/api/v1/mobile/requests/#{req.token}/pay", {}, idem: key = SecureRandom.uuid)
      assert_equal [403, "presence_required"], [response.status, code]
      assert_equal "open", req.reload.status
      signed(:post, phone, "/api/v1/mobile/requests/#{req.token}/pay", {}, idem: key, presence: true)
      assert_response :created, response.body
    end
    assert_equal "paid", req.reload.status
  end

  test "QR payment to a shop is scored (new phone + new shop -> presence), the presence retry pays once" do
    phone = ready_phone
    shop = merchant(fee_bps: 0)
    body = { merchant_id: shop.public_id, amount_minor: 2_500_00 }
    BotGuard.with_enforcement do
      signed(:post, phone, "/api/v1/mobile/qr/pay", body, idem: key = SecureRandom.uuid)
      assert_equal [403, "presence_required"], [response.status, code]
      assert_equal 0, PaymentIntent.where(customer_id: @u.id).count
      signed(:post, phone, "/api/v1/mobile/qr/pay", body, idem: key, presence: true)
      assert_response :created, response.body
      assert_equal "succeeded", response.parsed_body["status"]
    end
    assert_equal 1, PaymentIntent.where(customer_id: @u.id, status: "succeeded").count
  end

  test "order kept: money_out_guard! answers before idempotent(...) and the behaviour score" do
    phone = enroll_phone(@u)   # cooling off (no TOTP/passkey)
    calls = 0
    stub_singleton(BehaviourRisk, :score, ->(**) { calls += 1; raise "must not be scored" }) do
      BotGuard.with_enforcement do
        signed(:post, phone, "/api/v1/mobile/transfers", { to: user.handle, amount_minor: 15_000_00 }, idem: key = SecureRandom.uuid)
        assert_equal "new_device_cooling_off", code
        assert_nil IdempotencyKey.find_by(key:)
      end
    end
    assert_equal 0, calls
  end
end
