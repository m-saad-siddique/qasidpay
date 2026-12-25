# W8 appsec: a software "phone" for the attacker box that speaks W12's mobile protocol
# (mobile/docs/PROTOCOL.md: QP-SIG-1 request signatures, QP-PRESENCE-1, QP-ENROLL-1, sandbox
# attestation). Stdlib only (OpenSSL P-256). Same wire format as test/support/mobile_test_client.rb,
# re-implemented here because the attacker box has no app code.
require "openssl"
require "base64"
require "digest"
require "json"
require "securerandom"

module AppSec
  class Phone
    attr_reader :device_key, :presence_key
    attr_accessor :device_id, :access_token, :refresh_token, :enroll_status, :enroll_body

    def self.b64url(bin) = Base64.urlsafe_encode64(bin, padding: false)
    def self.sha(data) = Digest::SHA256.hexdigest(data.to_s.b)
    def self.spki(key) = Base64.strict_encode64(key.public_to_der)

    def self.canonical(method:, path:, body:, ts:, nonce:, device_id:, token:, version: "QP-SIG-1")
      [version, method.to_s.upcase, path.to_s, sha(body), ts.to_s, nonce.to_s, device_id.to_s, token.to_s.empty? ? "-" : sha(token)].join("\n")
    end

    def initialize
      @device_key = OpenSSL::PKey::EC.generate("prime256v1")
      @presence_key = OpenSSL::PKey::EC.generate("prime256v1")
    end

    def sign(key, data) = self.class.b64url(key.sign("SHA256", data))
    def device_pub = self.class.spki(device_key)
    def presence_pub = self.class.spki(presence_key)

    # sandbox attestation token (MOBILE_ATTESTATION=sandbox): payload signed by the device key
    def sandbox_token(request_hash, key: device_key, ts: Time.now.to_i, package: "app.qasidpay.sandbox")
      body = self.class.b64url(JSON.generate({ v: 1, request_hash:, package:, platform: "android", ts: }))
      "#{body}.#{sign(key, body)}"
    end

    def enrollment(ticket, challenge, integrity: nil)
      payload = ->(pub) { ["QP-ENROLL-1", challenge, self.class.sha(pub)].join("\n") }
      { enrollment_token: ticket, platform: "android", model: "RT Pixel", os_version: "15", app_version: "1.0.0",
        device_public_key: device_pub, presence_public_key: presence_pub,
        proof: sign(device_key, payload.(device_pub)), presence_proof: sign(presence_key, payload.(presence_pub)),
        integrity: integrity || { provider: "sandbox", token: sandbox_token(self.class.sha("enroll|#{challenge}")) },
        signals: { rooted: false, emulator: true, debugger: false, hooked: false, frida: false } }
    end

    # headers for one signed call. Every field can be overridden to forge a variant.
    def headers(method, path, body = "", token: access_token, ts: Time.now.to_i, nonce: SecureRandom.urlsafe_base64(18), key: device_key,
                device: device_id, sign_path: path, sign_body: body, sign_method: method, presence: false, presence_body: nil, idem: nil, mode: "test")
      canon = self.class.canonical(method: sign_method, path: sign_path, body: sign_body, ts:, nonce:, device_id: device, token:)
      h = { "QP-Device" => device.to_s, "QP-Timestamp" => ts.to_s, "QP-Nonce" => nonce, "QP-Signature" => sign(key, canon),
            "Content-Type" => "application/json", "QasidPay-Version" => "2026-12-19", "QP-Mode" => mode }
      h["Authorization"] = "Bearer #{token}" if token
      if presence
        pc = self.class.canonical(method: sign_method, path: sign_path, body: presence_body || sign_body, ts:, nonce:, device_id: device, token:, version: "QP-PRESENCE-1")
        h["QP-Presence-Signature"] = sign(presence_key, pc)
      end
      h["Idempotency-Key"] = idem if idem
      h
    end

    # sign in with the password + enroll this phone through the real endpoints
    def enroll!(client, email, password)
      r = client.request(:post, "/api/v1/mobile/auth/password", raw_body: JSON.generate(email:, password:), headers: { "Content-Type" => "application/json" })
      raise "mobile password auth: #{r.code} #{r.body[0, 200]}" unless r.code == "200"
      t = r.json
      r = client.request(:post, "/api/v1/mobile/devices", raw_body: JSON.generate(enrollment(t["enrollment_token"], t["challenge"])), headers: { "Content-Type" => "application/json" })
      raise "mobile enroll: #{r.code} #{r.body[0, 300]}" unless r.code == "201"
      b = r.json
      @device_id, @access_token, @refresh_token = b.dig("device", "id"), b["access_token"], b["refresh_token"]
      @enroll_body = b
      self
    end

    def call(client, verb, path, body = nil, **opts)
      raw = body.nil? ? "" : (body.is_a?(String) ? body : JSON.generate(body))
      client.request(verb, path, raw_body: raw.empty? ? nil : raw, headers: headers(verb.to_s.upcase, path, raw, **opts))
    end
  end
end
