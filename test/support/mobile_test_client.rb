# W12: a software stand-in for the phone - P-256 keys in memory instead of the Keystore / Secure
# Enclave - that speaks the exact wire protocol (mobile/docs/PROTOCOL.md). Integration tests drive
# the real controllers with it.
module MobileTestClient
  class Phone
    attr_reader :device_key, :presence_key
    attr_accessor :device_id, :access_token, :refresh_token

    def initialize
      @device_key = OpenSSL::PKey::EC.generate("prime256v1")
      @presence_key = OpenSSL::PKey::EC.generate("prime256v1")
    end

    def self.spki(key) = Base64.strict_encode64(key.public_to_der)
    def device_pub = self.class.spki(device_key)
    def presence_pub = self.class.spki(presence_key)
    def self.b64url(bin) = Base64.urlsafe_encode64(bin, padding: false)
    def sign(key, data) = self.class.b64url(key.sign("SHA256", data))

    def sandbox_token(request_hash, package: "app.qasidpay.sandbox", ts: Time.now.to_i)
      body = self.class.b64url(JSON.generate({ v: 1, request_hash:, package:, platform: "android", ts: }))
      "#{body}.#{sign(device_key, body)}"
    end

    def enroll_body(ticket, challenge, signals: {}, integrity: nil)
      { enrollment_token: ticket, platform: "android", model: "Pixel Test", os_version: "15", app_version: "1.0.0",
        device_public_key: device_pub, presence_public_key: presence_pub,
        proof: sign(device_key, Mobile::Signature.enrollment_payload(challenge, device_pub)),
        presence_proof: sign(presence_key, Mobile::Signature.enrollment_payload(challenge, presence_pub)),
        integrity: integrity || { provider: "sandbox", token: sandbox_token(Mobile::Signature.sha256_hex("enroll|#{challenge}")) },
        signals: { rooted: false, emulator: true, debugger: false, hooked: false, frida: false }.merge(signals) }
    end

    # Headers for one signed request. Pass presence: true to add the biometric signature;
    # presence_body: sign a DIFFERENT body with the presence key (attack test).
    def headers(method, path, body = "", token: access_token, presence: false, presence_body: nil, ts: Time.now.to_i, nonce: SecureRandom.urlsafe_base64(18),
                key: device_key, idem: nil)
      canon = Mobile::Signature.canonical(method:, path:, body:, timestamp: ts, nonce:, device_id:, access_token: token)
      h = { "QP-Device" => device_id, "QP-Timestamp" => ts.to_s, "QP-Nonce" => nonce, "QP-Signature" => sign(key, canon),
            "Content-Type" => "application/json", "QasidPay-Version" => "2026-12-19" }
      h["Authorization"] = "Bearer #{token}" if token
      if presence
        pcanon = Mobile::Signature.canonical(method:, path:, body: presence_body || body, timestamp: ts, nonce:, device_id:, access_token: token,
                                             version: Mobile::Signature::PRESENCE)
        h["QP-Presence-Signature"] = sign(presence_key, pcanon)
      end
      h["Idempotency-Key"] = idem if idem
      h
    end
  end

  # Signs in + enrolls a phone for `user` through the real endpoints.
  def enroll_phone(user, password: "correct horse battery", signals: {}, otp: nil)
    post "/api/v1/mobile/auth/password", params: { email: user.email_address, password:, otp: }.compact.to_json, headers: { "Content-Type" => "application/json" }
    assert_response :success, response.body
    t = response.parsed_body
    phone = Phone.new
    post "/api/v1/mobile/devices", params: phone.enroll_body(t["enrollment_token"], t["challenge"], signals:).to_json, headers: { "Content-Type" => "application/json" }
    assert_response :created, response.body
    b = response.parsed_body
    phone.device_id, phone.access_token, phone.refresh_token = b.dig("device", "id"), b["access_token"], b["refresh_token"]
    phone
  end

  def signed(verb, phone, path, body = nil, **opts)
    raw = body.nil? ? "" : body.to_json
    send(verb, path, params: raw.presence, headers: phone.headers(verb.to_s.upcase, path, raw, **opts))
  end
end
