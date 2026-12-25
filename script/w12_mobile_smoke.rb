# W12 live smoke of the mobile API against the running stack (software keys stand in for the phone).
#   docker compose exec -T web sh -c 'cat > /tmp/s.rb && bin/rails runner /tmp/s.rb' < script/w12_mobile_smoke.rb
# Uses the sandbox demo user ayesha@qasidpay.test; signs every request exactly like the app.
require "net/http"

BASE = URI("http://localhost:3000")
def http(method, path, body = nil, headers = {})
  req = Net::HTTP.const_get(method.capitalize).new(path, { "Content-Type" => "application/json", "X-Forwarded-Proto" => "https", "Host" => "localhost" }.merge(headers))
  req.body = body if body
  res = Net::HTTP.start(BASE.host, BASE.port) { _1.request(req) }
  [res.code.to_i, (JSON.parse(res.body) rescue res.body), res]
end

b64url = ->(bin) { Base64.urlsafe_encode64(bin, padding: false) }
dk, pk = OpenSSL::PKey::EC.generate("prime256v1"), OpenSSL::PKey::EC.generate("prime256v1")
dpub, ppub = Base64.strict_encode64(dk.public_to_der), Base64.strict_encode64(pk.public_to_der)
out = []
log = ->(step, code, extra = nil) { out << format("%-58s %3d %s", step, code, extra.to_s[0, 90]); puts out.last }

code, cfg = http("get", "/api/v1/mobile/config")
log.("GET config", code, "mode=#{cfg.dig('attestation', 'mode')}")
code, t = http("post", "/api/v1/mobile/auth/password", { email: "ayesha@qasidpay.test", password: "sandbox-pass-2026" }.to_json)
log.("POST auth/password", code, t.is_a?(Hash) ? (t.dig("error", "code") || "ticket ok") : t)
if code == 401 && t.dig("error", "code") == "otp_required"
  u = User.find_by!(email_address: "ayesha@qasidpay.test")
  code, t = http("post", "/api/v1/mobile/auth/password", { email: u.email_address, password: "sandbox-pass-2026", otp: u.totp.now }.to_json)
  log.("POST auth/password (+TOTP: new device needs 2nd factor)", code)
end
c = t["challenge"]
rh = OpenSSL::Digest::SHA256.hexdigest("enroll|#{c}")
jb = b64url.(JSON.generate({ v: 1, request_hash: rh, package: "app.qasidpay.sandbox", platform: "android", ts: Time.now.to_i }))
enroll = { enrollment_token: t["enrollment_token"], platform: "android", model: "Smoke Pixel", os_version: "15", app_version: "1.0.0",
           device_public_key: dpub, presence_public_key: ppub,
           proof: b64url.(dk.sign("SHA256", Mobile::Signature.enrollment_payload(c, dpub))),
           presence_proof: b64url.(pk.sign("SHA256", Mobile::Signature.enrollment_payload(c, ppub))),
           integrity: { provider: "sandbox", token: "#{jb}.#{b64url.(dk.sign('SHA256', jb))}" },
           signals: { rooted: false, emulator: true, frida: false } }
code, e = http("post", "/api/v1/mobile/devices", enroll.to_json)
log.("POST devices (enroll)", code, e.is_a?(Hash) ? e["device"]&.values_at("id", "attestation_verdict", "risk_level")&.join(" ") : e)
dev, at, rt = e.dig("device", "id"), e["access_token"], e["refresh_token"]

signed = lambda do |method, path, body = "", token: at, presence: false, nonce: SecureRandom.urlsafe_base64(18), extra: {}|
  ts = Time.now.to_i
  canon = Mobile::Signature.canonical(method: method.upcase, path:, body:, timestamp: ts, nonce:, device_id: dev, access_token: token)
  h = { "QP-Device" => dev, "QP-Timestamp" => ts.to_s, "QP-Nonce" => nonce, "QP-Signature" => b64url.(dk.sign("SHA256", canon)), "QP-Mode" => "test" }.merge(extra)
  h["Authorization"] = "Bearer #{token}" if token
  h["QP-Presence-Signature"] = b64url.(pk.sign("SHA256", canon.sub("QP-SIG-1\n", "QP-PRESENCE-1\n"))) if presence
  [h, http(method, path, body.presence, h)]
end

_, (code, home) = signed.("get", "/api/v1/mobile/home")
log.("GET home (signed)", code, home.is_a?(Hash) ? "PKR #{home['balances']&.first&.dig('available_minor')} activity=#{home['activity']&.size}" : home)
h, (code, _) = signed.("get", "/api/v1/mobile/notifications")
log.("GET notifications", code)
code, r, = http("get", "/api/v1/mobile/notifications", nil, h)
log.("  replay the same signed request", code, r.dig("error", "code"))
_, (code, r) = signed.("get", "/api/v1/mobile/home", token: "qpat_stolen")
log.("  forged access token", code, r.dig("error", "code"))
body = { to: "bilal", amount_minor: 15_000_00 }.to_json
_, (code, r) = signed.("post", "/api/v1/mobile/transfers", body, extra: { "Idempotency-Key" => SecureRandom.uuid })
log.("POST transfer Rs 15,000 without biometric", code, r.dig("error", "code"))
_, (code, r) = signed.("post", "/api/v1/mobile/token/refresh", { refresh_token: rt }.to_json, token: nil)
log.("POST token/refresh (rotation)", code, r.is_a?(Hash) && r["refresh_token"] ? "rotated" : r)
sleep 2.2
_, (code, r) = signed.("post", "/api/v1/mobile/token/refresh", { refresh_token: rt }.to_json, token: nil)
log.("POST token/refresh with the OLD token (stolen copy)", code, r.dig("error", "code"))
_, (code, r) = signed.("get", "/api/v1/mobile/home")
log.("GET home after reuse detection", code, r.dig("error", "code"))
File.write("/tmp/w12-smoke.txt", out.join("\n") + "\n")
