require "test_helper"
require_relative "../support/mobile_test_client"

# W12: the signed-request protocol end to end through the real controllers (PROTOCOL §2-§4).
class W12MobileSecurityTest < ActionDispatch::IntegrationTest
  include MobileTestClient

  setup do
    @u = user("Ayesha Test")
    fund(@u, 50_000_00)
    @phone = enroll_phone(@u)
  end

  test "enrollment creates an active, sandbox-attested device and notifies the user" do
    d = MobileDevice.find_by!(public_id: @phone.device_id)
    assert_equal ["active", "device", "low"], [d.status, d.attestation_verdict, d.risk_level]
    assert d.cooling_off?, "a user without TOTP/passkey gets the 24 h new-device cool-off"
    assert @u.notifications.where(kind: "security").where("title LIKE ?", "New device%").exists?
    assert AuditLog.where(action: "mobile.device_enrolled").exists?
  end

  test "a user with TOTP must give the code to enroll a new device, and then has no cool-off" do
    @u.update!(totp_secret: ROTP::Base32.random, totp_enabled: true)
    post "/api/v1/mobile/auth/password", params: { email: @u.email_address, password: "correct horse battery" }.to_json, headers: { "Content-Type" => "application/json" }
    assert_response :unauthorized
    assert_equal "otp_required", response.parsed_body.dig("error", "code")
    phone = enroll_phone(@u, otp: @u.totp.now)
    refute MobileDevice.find_by!(public_id: phone.device_id).cooling_off?
  end

  test "enrollment ticket is single use and proofs must be by the enrolled keys" do
    post "/api/v1/mobile/auth/password", params: { email: @u.email_address, password: "correct horse battery" }.to_json, headers: { "Content-Type" => "application/json" }
    t = response.parsed_body
    p2 = Phone.new
    body = p2.enroll_body(t["enrollment_token"], t["challenge"])
    body[:proof] = p2.sign(p2.presence_key, "forged")
    post "/api/v1/mobile/devices", params: body.to_json, headers: { "Content-Type" => "application/json" }
    assert_response :unauthorized
    post "/api/v1/mobile/devices", params: p2.enroll_body(t["enrollment_token"], t["challenge"]).to_json, headers: { "Content-Type" => "application/json" }
    assert_equal "enrollment_invalid", response.parsed_body.dig("error", "code"), "a ticket is burnt by the first attempt"
  end

  test "signed request works; wrong key, tampered body, skew, replay and missing token are refused" do
    signed(:get, @phone, "/api/v1/mobile/home")
    assert_response :success
    assert_equal 50_000_00, response.parsed_body["balances"].find { _1["currency"] == "PKR" }["available_minor"]
    assert response.headers["QP-Server-Time"].present?

    attacker = OpenSSL::PKey::EC.generate("prime256v1")
    get "/api/v1/mobile/home", headers: @phone.headers("GET", "/api/v1/mobile/home", key: attacker)
    assert_equal "signature_invalid", response.parsed_body.dig("error", "code")

    body = { to: "x", amount_minor: 100_00 }.to_json
    h = @phone.headers("POST", "/api/v1/mobile/transfers", body, idem: SecureRandom.uuid)
    post "/api/v1/mobile/transfers", params: { to: "x", amount_minor: 900_00 }.to_json, headers: h
    assert_equal "signature_invalid", response.parsed_body.dig("error", "code"), "body hash is signed"

    get "/api/v1/mobile/home", headers: @phone.headers("GET", "/api/v1/mobile/home", ts: Time.now.to_i - 300)
    assert_equal "timestamp_skew", response.parsed_body.dig("error", "code")

    h = @phone.headers("GET", "/api/v1/mobile/home")
    get "/api/v1/mobile/home", headers: h
    assert_response :success
    get "/api/v1/mobile/home", headers: h
    assert_equal "nonce_replayed", response.parsed_body.dig("error", "code")

    get "/api/v1/mobile/home", headers: @phone.headers("GET", "/api/v1/mobile/home", token: nil)
    assert_equal "token_invalid", response.parsed_body.dig("error", "code")
  end

  test "an access token stolen from one device is useless on another (bound to device + family)" do
    other = enroll_phone(@u)
    stolen = @phone.access_token
    get "/api/v1/mobile/home", headers: other.headers("GET", "/api/v1/mobile/home", token: stolen)
    assert_equal "token_invalid", response.parsed_body.dig("error", "code")
  end

  test "expired access token says token_expired so the app refreshes" do
    travel 6.minutes do
      signed(:get, @phone, "/api/v1/mobile/home")
      assert_equal "token_expired", response.parsed_body.dig("error", "code")
    end
  end

  test "revoked device is refused at once, from the app and from the web Security page" do
    signed(:post, @phone, "/api/v1/mobile/token/revoke", {})
    assert_response :success
    signed(:get, @phone, "/api/v1/mobile/home")
    assert_equal "device_revoked", response.parsed_body.dig("error", "code")
  end

  test "refresh rotates; replaying the old refresh token revokes the family and the device" do
    old = @phone.refresh_token
    signed(:post, @phone, "/api/v1/mobile/token/refresh", { refresh_token: old }, token: nil)
    assert_response :success, response.body
    fresh = response.parsed_body
    refute_equal old, fresh["refresh_token"]
    @phone.access_token = fresh["access_token"]
    signed(:get, @phone, "/api/v1/mobile/home")
    assert_response :success

    # the thief replays the old (already used) refresh token, later than a client race could
    travel 3.seconds
    signed(:post, @phone, "/api/v1/mobile/token/refresh", { refresh_token: old }, token: nil)
    assert_equal "refresh_token_reused", response.parsed_body.dig("error", "code")
    d = MobileDevice.find_by!(public_id: @phone.device_id)
    assert_equal ["revoked", "refresh_token_reuse"], [d.status, d.revoked_reason]
    assert MobileRefreshToken.where(family: d.token_family, revoked_at: nil).none?, "whole family revoked"
    assert RiskAlert.where(user: @u, rule: "refresh_token_reuse").exists?
    signed(:get, @phone, "/api/v1/mobile/home")
    assert_equal "device_revoked", response.parsed_body.dig("error", "code"), "the newer access token dies too"
  end

  test "auto-lock is server-enforced: an idle refresh token needs a presence signature, a stolen one is still caught" do
    travel 11.minutes
    signed(:post, @phone, "/api/v1/mobile/token/refresh", { refresh_token: @phone.refresh_token }, token: nil)
    assert_equal [403, "presence_required"], [response.status, response.parsed_body.dig("error", "code")]
    assert_equal "active", MobileDevice.find_by!(public_id: @phone.device_id).status, "nothing consumed"
    signed(:post, @phone, "/api/v1/mobile/token/refresh", { refresh_token: @phone.refresh_token }, token: nil, presence: true)
    assert_response :success, response.body
    # the idle rule never shields a thief: another device presenting the old token = reuse
    other = enroll_phone(@u)
    signed(:post, other, "/api/v1/mobile/token/refresh", { refresh_token: @phone.refresh_token }, token: nil)
    assert_equal "refresh_token_reused", response.parsed_body.dig("error", "code")
  end

  test "a refresh token presented by a different device counts as theft" do
    other = enroll_phone(@u)
    signed(:post, other, "/api/v1/mobile/token/refresh", { refresh_token: @phone.refresh_token }, token: nil)
    assert_equal "refresh_token_reused", response.parsed_body.dig("error", "code")
    assert_equal "revoked", MobileDevice.find_by!(public_id: @phone.device_id).status
  end

  test "presence: required above the threshold, bound to the exact body, cool-off caps new devices" do
    bilal = user("Bilal Test")
    MobileDevice.where(public_id: @phone.device_id).update_all(cooling_off_until: nil)
    small = { to: bilal.handle, amount_minor: 500_00, note: "tea" }
    signed(:post, @phone, "/api/v1/mobile/transfers", small, idem: SecureRandom.uuid)
    assert_response :created, response.body

    big = { to: bilal.handle, amount_minor: 15_000_00 }
    key = SecureRandom.uuid
    signed(:post, @phone, "/api/v1/mobile/transfers", big, idem: key)
    assert_equal "presence_required", response.parsed_body.dig("error", "code")
    signed(:post, @phone, "/api/v1/mobile/transfers", big, idem: key, presence: true, presence_body: { to: bilal.handle, amount_minor: 100_00 }.to_json)
    assert_equal "presence_invalid", response.parsed_body.dig("error", "code"), "approval of Rs 100 cannot authorise Rs 15,000"
    signed(:post, @phone, "/api/v1/mobile/transfers", big, idem: key, presence: true)
    assert_response :created, response.body
    assert_equal 15_000_00, response.parsed_body["amount_minor"]

    MobileDevice.where(public_id: @phone.device_id).update_all(cooling_off_until: 1.day.from_now)
    signed(:post, @phone, "/api/v1/mobile/transfers", big, idem: SecureRandom.uuid, presence: true)
    assert_equal "new_device_cooling_off", response.parsed_body.dig("error", "code")
  end

  test "Frida detected => risk high, money-out blocked, alert raised; reads still work" do
    signed(:post, @phone, "/api/v1/mobile/signals", { signals: { frida: true, hooked: true } })
    assert_equal "high", response.parsed_body["risk_level"]
    assert RiskAlert.where(user: @u, rule: "mobile_integrity").exists?
    signed(:post, @phone, "/api/v1/mobile/transfers", { to: user.handle, amount_minor: 100_00 }, idem: SecureRandom.uuid, presence: true)
    assert_equal "risk_blocked", response.parsed_body.dig("error", "code")
    signed(:get, @phone, "/api/v1/mobile/home")
    assert_response :success
    # a later "all clean" report from the (possibly tampered) client never lowers the risk
    signed(:post, @phone, "/api/v1/mobile/signals", { signals: { frida: false } })
    assert_equal "high", response.parsed_body["risk_level"]
  end

  test "rooted signals at enrollment give a medium-risk device that needs presence for every payment" do
    phone = enroll_phone(@u, signals: { rooted: true })
    d = MobileDevice.find_by!(public_id: phone.device_id)
    assert_equal ["basic", "medium"], [d.attestation_verdict, d.risk_level]
    d.update_columns(cooling_off_until: nil)
    signed(:post, phone, "/api/v1/mobile/transfers", { to: user.handle, amount_minor: 100_00 }, idem: SecureRandom.uuid)
    assert_equal "presence_required", response.parsed_body.dig("error", "code")
  end

  test "card reveal always needs presence and is audited; someone else's card is 404" do
    card = Card.issue!(@u, "live")
    path = "/api/v1/mobile/cards/card_#{card.id}/reveal"
    signed(:post, @phone, path, {})
    assert_equal "presence_required", response.parsed_body.dig("error", "code")
    signed(:post, @phone, path, {}, presence: true)
    assert_response :success
    assert_equal card.pan, response.parsed_body["pan"]
    assert_equal "no-store", response.headers["Cache-Control"]
    assert AuditLog.where(action: "card.details_viewed").exists?
    other = Card.issue!(user, "live")
    signed(:post, @phone, "/api/v1/mobile/cards/card_#{other.id}/reveal", {}, presence: true)
    assert_response :not_found
  end

  test "revoking another device needs presence; another user's device is 404" do
    second = enroll_phone(@u)
    signed(:delete, @phone, "/api/v1/mobile/devices/#{second.device_id}")
    assert_equal "presence_required", response.parsed_body.dig("error", "code")
    signed(:delete, @phone, "/api/v1/mobile/devices/#{second.device_id}", nil, presence: true)
    assert_response :success
    stranger = enroll_phone(user)
    signed(:delete, @phone, "/api/v1/mobile/devices/#{stranger.device_id}", nil, presence: true)
    assert_response :not_found
  end

  test "web Security page lists phones and revokes one (fresh session)" do
    post session_path, params: { email_address: @u.email_address, password: "correct horse battery" }
    get security_path
    assert_response :success
    assert_match "Pixel Test (Android)", response.body
    delete mobile_device_security_path(@phone.device_id)
    assert_redirected_to security_path
    assert_equal "revoked", MobileDevice.find_by!(public_id: @phone.device_id).status
  end

  test "oversized bodies are refused before any parsing (64 KB, 12 MB for KYC)" do
    signed(:post, @phone, "/api/v1/mobile/signals", { signals: { details: ["x" * 70_000] } })
    assert_equal [413, "body_too_large"], [response.status, response.parsed_body.dig("error", "code")]
    post "/api/v1/mobile/auth/password", params: { email: "a@b.c", password: "x" * 70_000 }.to_json, headers: { "Content-Type" => "application/json" }
    assert_response 413
  end

  test "openapi documents the mobile API with the signed security scheme" do
    get api_v1_openapi_path
    doc = response.parsed_body
    assert doc.dig("components", "securitySchemes", "mobileSigned")
    assert_equal [{ "mobileSigned" => [] }], doc.dig("paths", "/mobile/transfers", "post", "security")
    assert_equal [], doc.dig("paths", "/mobile/auth/password", "post", "security")
  end
end
