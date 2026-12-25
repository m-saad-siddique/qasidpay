require "test_helper"
require_relative "../../support/mobile_test_client"

# W12: attestation verifiers on synthetic evidence, push sweep, BVS, refresh race.
class W12MobileServicesTest < ActiveSupport::TestCase
  Phone = MobileTestClient::Phone

  def ca(name, key, issuer: nil, issuer_key: nil, ca: true, ext: [])
    c = OpenSSL::X509::Certificate.new
    c.version = 2
    c.serial = SecureRandom.random_number(2**64)
    c.subject = OpenSSL::X509::Name.parse("/CN=#{name}")
    c.issuer = issuer ? issuer.subject : c.subject
    c.public_key = key.is_a?(OpenSSL::PKey::EC) ? OpenSSL::PKey.read(key.public_to_der) : key
    c.not_before = Time.now - 60
    c.not_after = Time.now + 86_400
    ef = OpenSSL::X509::ExtensionFactory.new(issuer || c, c)
    c.add_extension(ef.create_extension("basicConstraints", ca ? "CA:TRUE" : "CA:FALSE", true))
    ext.each { c.add_extension(_1) }
    c.sign(issuer_key || key, OpenSSL::Digest.new("SHA256"))
    c
  end

  def ctx(tag, inner) = OpenSSL::ASN1::ASN1Data.new([inner], tag, :CONTEXT_SPECIFIC)

  def key_description(challenge, level: 2, package: "app.qasidpay.sandbox")
    app_id = OpenSSL::ASN1::Sequence([OpenSSL::ASN1::Set([OpenSSL::ASN1::Sequence([OpenSSL::ASN1::OctetString(package), OpenSSL::ASN1::Integer(1)])]),
                                      OpenSSL::ASN1::Set([OpenSSL::ASN1::OctetString("\x01" * 32)])]).to_der
    sw = OpenSSL::ASN1::Sequence([ctx(709, OpenSSL::ASN1::OctetString(app_id))])
    hw = OpenSSL::ASN1::Sequence([ctx(1, OpenSSL::ASN1::Set([OpenSSL::ASN1::Integer(2)])), ctx(702, OpenSSL::ASN1::Integer(0)),
                                  ctx(704, OpenSSL::ASN1::Sequence([OpenSSL::ASN1::OctetString("k" * 32), OpenSSL::ASN1::Boolean(true),
                                                                     OpenSSL::ASN1::Enumerated(0), OpenSSL::ASN1::OctetString("h" * 32)]))])
    OpenSSL::ASN1::Sequence([OpenSSL::ASN1::Integer(300), OpenSSL::ASN1::Enumerated(level), OpenSSL::ASN1::Integer(300), OpenSSL::ASN1::Enumerated(level),
                             OpenSSL::ASN1::OctetString(challenge), OpenSSL::ASN1::OctetString(""), sw, hw]).to_der
  end

  def android_chain(phone, challenge_bytes, **kd)
    rk, ik = OpenSSL::PKey::EC.generate("prime256v1"), OpenSSL::PKey::EC.generate("prime256v1")
    root = ca("Test Attestation Root", rk)
    inter = ca("Test Intermediate", ik, issuer: root, issuer_key: rk)
    ext = OpenSSL::X509::Extension.new(Mobile::KeyAttestation::OID, key_description(challenge_bytes, **kd), false)
    leaf = ca("Android Keystore Key", phone.device_key, issuer: inter, issuer_key: ik, ca: false, ext: [ext])
    [[leaf, inter, root].map { Base64.strict_encode64(_1.to_der) }, root]
  end

  test "Android key attestation: trusted root + our challenge => strongbox; wrong challenge or key rejected" do
    phone = Phone.new
    challenge = SecureRandom.urlsafe_base64(32)
    raw = Base64.urlsafe_decode64(challenge + "=" * ((4 - challenge.length % 4) % 4))
    chain, root = android_chain(phone, raw)
    r = Mobile::KeyAttestation.verify(chain, challenge:, public_key_b64: phone.device_pub, package: "app.qasidpay.sandbox", trusted_roots: [root.public_key.to_der])
    assert r.ok, r.reason
    assert_equal ["strongbox", "verified", true, "app.qasidpay.sandbox"], [r.security_level, r.boot_state, r.device_locked, r.package]

    untrusted = Mobile::KeyAttestation.verify(chain, challenge:, public_key_b64: phone.device_pub)   # default = Google roots only
    assert untrusted.ok
    assert_equal "software", untrusted.security_level, "a chain that does not end at Google is software"

    refute Mobile::KeyAttestation.verify(chain, challenge: SecureRandom.urlsafe_base64(32), public_key_b64: phone.device_pub).ok
    refute Mobile::KeyAttestation.verify(chain, challenge:, public_key_b64: Phone.new.device_pub).ok, "chain for another key"
    other_app, = android_chain(phone, raw, package: "com.evil.clone")
    refute Mobile::KeyAttestation.verify(other_app, challenge:, public_key_b64: phone.device_pub, package: "app.qasidpay.sandbox").ok
  end

  test "Google attestation roots ship with the app (RSA + EC)" do
    assert_operator Mobile::KeyAttestation.roots.size, :>=, 2
  end

  test "Attestation dispatcher rejects a key-attestation chain made for another challenge" do
    phone = Phone.new
    c = SecureRandom.urlsafe_base64(32)
    chain, = android_chain(phone, "not-our-challenge")
    r = Mobile::Attestation.verify(platform: "android", challenge: c, device_public_key: phone.device_pub, request_hash: "x",
                                   key_attestation: { device: chain }, integrity: nil, signals: {})
    assert r[:reject]
    assert_match "challenge", r[:reason]
  end

  test "App Attest: synthetic attestation with an injected root verifies; tampered nonce does not" do
    rk, ik, ck = Array.new(3) { OpenSSL::PKey::EC.generate("prime256v1") }
    root = ca("Test App Attest Root", rk)
    inter = ca("Test App Attest CA 1", ik, issuer: root, issuer_key: rk)
    point = ck.public_key.to_octet_string(:uncompressed)
    key_id = OpenSSL::Digest::SHA256.digest(point)
    request_hash = Mobile::Signature.sha256_hex("enroll|challenge")
    client_data_hash = Mobile::AppAttest.client_data_hash(request_hash)   # SHA-256 of the hex text (iOS)
    auth = OpenSSL::Digest::SHA256.digest("TEAM123456.app.qasidpay.sandbox") + [0x41].pack("C") + [0].pack("N") + "appattestdevelop".b + [32].pack("n") + key_id
    nonce = OpenSSL::Digest::SHA256.digest(auth + client_data_hash)
    ext_der = OpenSSL::ASN1::Sequence([ctx(1, OpenSSL::ASN1::OctetString(nonce))]).to_der
    cred = ca("cred", ck, issuer: inter, issuer_key: ik, ca: false, ext: [OpenSSL::X509::Extension.new(Mobile::AppAttest::NONCE_OID, ext_der, false)])
    obj = { "fmt" => "apple-appattest", "attStmt" => { "x5c" => [cred.to_der.b, inter.to_der.b], "receipt" => "r".b }, "authData" => auth.b }
    b64 = "attestation.#{Base64.urlsafe_encode64(CBOR.encode(obj), padding: false)}"
    ok = Mobile::AppAttest.verify(b64, key_id_b64: Base64.strict_encode64(key_id), client_data_hash:, trusted_root: root, expected_app_id: "TEAM123456.app.qasidpay.sandbox")
    assert ok.ok, ok.reason
    assert_equal "development", ok.environment
    bad = Mobile::AppAttest.verify(b64, key_id_b64: Base64.strict_encode64(key_id), client_data_hash: OpenSSL::Digest::SHA256.digest("other"), trusted_root: root,
                                   expected_app_id: "TEAM123456.app.qasidpay.sandbox")
    refute bad.ok
    refute Mobile::AppAttest.verify(b64, key_id_b64: Base64.strict_encode64(key_id), client_data_hash:).ok, "not Apple's root"

    # later: an assertion signed by the attested key, counter must grow
    a_auth = OpenSSL::Digest::SHA256.digest("TEAM123456.app.qasidpay.sandbox") + [0x01].pack("C") + [1].pack("N")
    a_cdh = Mobile::AppAttest.client_data_hash("attest|n1")
    sig = ck.sign("SHA256", OpenSSL::Digest::SHA256.digest(a_auth + a_cdh))
    assertion = CBOR.encode({ "signature" => sig.b, "authenticatorData" => a_auth.b })
    a = Mobile::AppAttest.verify_assertion(assertion, public_key_b64: ok.public_key, counter: 0, client_data_hash: a_cdh, expected_app_id: "TEAM123456.app.qasidpay.sandbox")
    assert a.ok, a.reason
    refute Mobile::AppAttest.verify_assertion(assertion, public_key_b64: ok.public_key, counter: 1, client_data_hash: a_cdh, expected_app_id: "TEAM123456.app.qasidpay.sandbox").ok, "replayed counter"
    assert_equal ["assertion", assertion.b], Mobile::AppAttest.split_token("assertion.#{Base64.urlsafe_encode64(assertion, padding: false)}")
  end

  test "Play Integrity verdict evaluation" do
    good = { "requestDetails" => { "requestHash" => "abc", "requestPackageName" => "app.qasidpay.sandbox", "timestampMillis" => (Time.now.to_f * 1000).to_i },
             "appIntegrity" => { "appRecognitionVerdict" => "PLAY_RECOGNIZED" },
             "deviceIntegrity" => { "deviceRecognitionVerdict" => %w[MEETS_BASIC_INTEGRITY MEETS_DEVICE_INTEGRITY] } }
    assert_equal "device", Mobile::PlayIntegrity.evaluate(good, request_hash: "abc").verdict
    assert_equal "failed", Mobile::PlayIntegrity.evaluate(good, request_hash: "other").verdict
    sideloaded = good.merge("appIntegrity" => { "appRecognitionVerdict" => "UNRECOGNIZED_VERSION" })
    assert_equal "failed", Mobile::PlayIntegrity.evaluate(sideloaded, request_hash: "abc").verdict
    assert_equal :unconfigured, Mobile::PlayIntegrity.verify("tok", request_hash: "abc").status
  end

  test "sandbox verifier: signed by the device key, bound to the request, deterministic from signals" do
    phone = Phone.new
    rh = Mobile::Signature.sha256_hex("enroll|c")
    v = ->(token, signals = {}) { Mobile::Attestation::SandboxVerifier.verify(token, device_public_key: phone.device_pub, request_hash: rh, signals:)[:verdict] }
    assert_equal "device", v.(phone.sandbox_token(rh))
    assert_equal "basic", v.(phone.sandbox_token(rh), { "rooted" => true })
    assert_equal "failed", v.(phone.sandbox_token(rh), { "frida" => true })
    assert_equal "failed", v.(phone.sandbox_token("other"))
    assert_equal "failed", v.(Phone.new.sandbox_token(rh)), "signed by another key"
    assert_equal "failed", v.(phone.sandbox_token(rh, ts: Time.now.to_i - 3_600))
  end

  test "signature canonical string matches the app's (golden vector shared with mobile/__tests__)" do
    c = Mobile::Signature.canonical(method: "post", path: "/api/v1/mobile/transfers?x=1", body: '{"a":1}', timestamp: 1_766_300_000,
                                    nonce: "AAAAAAAAAAAAAAAAAAAAAA", device_id: "mdev_X", access_token: "qpat_t")
    assert_equal ["QP-SIG-1", "POST", "/api/v1/mobile/transfers?x=1", OpenSSL::Digest::SHA256.hexdigest('{"a":1}'), "1766300000",
                  "AAAAAAAAAAAAAAAAAAAAAA", "mdev_X", OpenSSL::Digest::SHA256.hexdigest("qpat_t")].join("\n"), c
    assert_raises(Mobile::Signature::Invalid) { Mobile::Signature.public_key(Base64.strict_encode64(OpenSSL::PKey::RSA.new(2048).public_to_der)) }
    refute Mobile::Signature.valid?(Phone.new.device_pub, "!!notbase64!!", c)
  end

  def device_for(user)
    p = Phone.new
    MobileDevice.create!(user:, platform: "android", label: "Test (Android)", device_public_key: p.device_pub, presence_public_key: p.presence_pub,
                         device_key_digest: Mobile::Signature.sha256_hex(p.device_pub), token_family: SecureRandom.uuid, push_provider: "sandbox")
  end

  test "push sweep: one inbox row per device x notification, idempotent, no PII in real payloads" do
    u = user
    d1, d2 = device_for(u), device_for(u)
    stranger = user
    Notification.notify!(u, "payment", "Rs 500 from Bilal Ahmed", "for chai")
    Notification.notify!(stranger, "payment", "Rs 9 from X")
    Mobile::Push.sweep!(grace: 0.seconds)
    assert_equal 1, d1.push_messages.count
    assert_equal 1, d2.push_messages.count
    MobilePushMessage.connection.execute("UPDATE mobile_push_cursors SET last_id = 0")   # replay the whole sweep
    Mobile::Push.sweep!(grace: 0.seconds)
    assert_equal 1, d1.push_messages.count, "the UNIQUE index makes a re-sweep a no-op"
    inbox = Mobile::Push.inbox!(d1)
    assert_equal "Rs 500 from Bilal Ahmed", inbox.first[:title]
    assert_empty Mobile::Push.inbox!(d1, after: inbox.first[:id])
    payload = Mobile::Push.payload(d1.push_messages.first)
    refute_match(/Bilal|500|chai/, payload.to_json)
    d2.revoke!(reason: "test")
    Notification.notify!(u, "payment", "later")
    Mobile::Push.sweep!(grace: 0.seconds)
    assert_equal 1, d2.push_messages.count, "revoked devices get nothing"
  end

  test "banksim BVS is deterministic for all four verdicts" do
    ENV["BANK_STATE_FILE"] ||= "/tmp/w12-banksim-#{Process.pid}.json"
    load Rails.root.join("banksim/app.rb").to_s unless defined?(BankSim)
    sim = BankSim.new
    call = ->(cnic, passed: %w[blink smile], score: 0.9) do
      sim.send(:nadra_bvs, { "cnic" => cnic, "selfie_sha256" => "a" * 64, "liveness" => { "required" => %w[blink smile], "passed" => passed, "score" => score } })
    end
    body = ->(r) { JSON.parse(r[2].first) }
    assert_equal "verified", body.(call.("35202-1234567-1"))["verdict"]
    assert_equal "not_found", body.(call.("3520212349999"))["verdict"]
    assert_equal "face_mismatch", body.(call.("3520212348888"))["verdict"]
    assert_equal "liveness_failed", body.(call.("35202-1234567-1", passed: %w[blink]))["verdict"]
    assert_equal "liveness_failed", body.(call.("35202-1234567-1", score: 0.4))["verdict"]
    assert_equal body.(call.("35202-1234567-1")), body.(call.("35202-1234567-1")), "same input, same answer"
  end
end

# Real threads + real commits (no transactional test wrapper), cleaned up by hand.
class W12RefreshRaceTest < ActiveSupport::TestCase
  self.use_transactional_tests = false
  Phone = MobileTestClient::Phone

  teardown do
    next unless @cleanup
    u, d = @cleanup
    MobileRefreshToken.where(mobile_device_id: d.id).delete_all
    ActiveRecord::Base.connection.exec_delete(ActiveRecord::Base.sanitize_sql_array(["DELETE FROM mobile_nonces WHERE mobile_device_id = ?", d.id]))
    MobileDevice.where(id: d.id).delete_all
    # the race loser may have been audited (mobile.refresh_race): the audit chain is append-only, so
    # a user it names stays (an inert row in the test book)
    User.where(id: u.id).delete_all unless AuditLog.where(user_id: u.id).exists?
  end

  test "two parallel refreshes with the same token: exactly one gets a new pair, nothing revoked" do
    u = user
    p = Phone.new
    d = MobileDevice.create!(user: u, platform: "android", label: "Race (Android)", device_public_key: p.device_pub, presence_public_key: p.presence_pub,
                             device_key_digest: Mobile::Signature.sha256_hex(p.device_pub), token_family: SecureRandom.uuid)
    @cleanup = [u, d]
    raw = Mobile::TokenService.issue!(d)[:refresh_token]
    barrier = Concurrent::CyclicBarrier.new(2)
    results = Array.new(2) do
      Thread.new do
        ActiveRecord::Base.connection_pool.with_connection do
          barrier.wait
          Mobile::TokenService.refresh!(device: MobileDevice.find(d.id), raw:) && :ok
        rescue Mobile::TokenService::Conflict
          :conflict
        end
      end
    end.map(&:value)
    assert_equal %i[conflict ok], results.sort
    assert_equal "active", d.reload.status
  end

end
