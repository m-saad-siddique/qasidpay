# W12: one verdict per device from what the platform can prove (PROTOCOL §5).
#
#   Android: hardware key attestation (Mobile::KeyAttestation) + Play Integrity (Mobile::PlayIntegrity)
#   iOS:     App Attest (Mobile::AppAttest); the per-request key lives in the Secure Enclave
#   Sandbox: MOBILE_ATTESTATION=sandbox (default here - no Google/Apple keys exist locally) also
#            accepts `provider: "sandbox"` tokens (SandboxVerifier below). MOBILE_ATTESTATION=real refuses them.
#
# verdict: strong | device | basic | failed | unverified. A broken proof (wrong challenge, a chain
# for another key, a replayed App Attest nonce) REJECTS the enrollment instead of downgrading it.
module Mobile
  module Attestation
    module_function

    def mode = ENV.fetch("MOBILE_ATTESTATION", "sandbox") == "real" ? "real" : "sandbox"
    def sandbox? = mode == "sandbox"

    # device: the enrolled MobileDevice on re-attestation (App Attest assertions need its stored key + counter).
    def verify(platform:, challenge:, device_public_key:, request_hash:, key_attestation:, integrity:, signals:, device: nil)
      integrity = (integrity || {}).to_h.stringify_keys
      details = { mode:, provider: integrity["provider"].to_s.presence || "none" }
      level = platform == "ios" ? "secure_enclave" : "unknown"
      cap = nil
      out = { reject: false, reason: nil, app_attest_key_id: nil, app_attest_counter: nil }

      chain = Array((key_attestation || {}).to_h.stringify_keys["device"])
      if platform == "android" && chain.any? && challenge
        ka = KeyAttestation.verify(chain, challenge:, public_key_b64: device_public_key, package: PlayIntegrity.package)
        return out.merge(reject: true, reason: ka.reason, verdict: "failed", security_level: "software", details: details.merge(key_attestation: ka.details)) unless ka.ok
        level = ka.security_level
        details[:key_attestation] = ka.details
        cap = "basic" if ka.google_root && (ka.boot_state != "verified" || ka.device_locked == false)   # unlocked bootloader
      end

      verdict =
        case integrity["provider"]
        when "play_integrity"
          r = PlayIntegrity.verify(integrity["token"], request_hash:)
          details[:play_integrity] = { status: r.status, reason: r.reason }.merge(r.details)
          r.status == :unconfigured && sandbox? ? sandbox_fallback(details) : r.verdict
        when "app_attest"
          cdh = AppAttest.client_data_hash(request_hash)
          kind, raw = AppAttest.split_token(integrity["token"])
          prior = device&.attestation.to_h["app_attest"].to_h
          r = if kind == "assertion" && prior["public_key"]
                AppAttest.verify_assertion(raw, public_key_b64: prior["public_key"], counter: device.app_attest_counter, client_data_hash: cdh)
              else
                AppAttest.verify(integrity["token"], key_id_b64: integrity["key_id"], client_data_hash: cdh)
              end
          return out.merge(reject: true, reason: r.reason, verdict: "failed", security_level: level, details: details.merge(app_attest: { reason: r.reason })) unless r.ok
          env = r.environment || prior["environment"]
          details[:app_attest] = { environment: env, public_key: r.public_key, kind: }
          out[:app_attest_key_id], out[:app_attest_counter] = r.key_id || device&.app_attest_key_id, r.counter
          env == "production" || sandbox? ? "device" : "basic"
        when "sandbox"
          if sandbox?
            s = SandboxVerifier.verify(integrity["token"], device_public_key:, request_hash:, signals:)
            details[:sandbox] = s.except(:verdict)
            s[:verdict]
          else
            details[:reason] = "sandbox tokens are refused in real mode"
            "unverified"
          end
        else "unverified"
        end
      verdict = "device" if verdict == "strong" && level == "software"
      verdict = cap if cap && %w[strong device].include?(verdict)
      out.merge(verdict:, security_level: level, details:)
    end

    def sandbox_fallback(details)
      details[:note] = "Play Integrity not configured; sandbox"
      "unverified"
    end

    # Sandbox stand-in for Play Integrity / App Attest. Token = b64url(JSON) + "." + b64url(DER
    # signature by the DEVICE key over the b64url(JSON) text). JSON:
    #   {"v":1,"request_hash":"<hex>","package":"app.qasidpay.sandbox","platform":"android|ios","ts":<unix>}
    # Deterministic verdict from the (untrusted) signals: hooked/frida -> failed, rooted -> basic, else device.
    # It proves key possession + freshness + binding to this request; it can never prove device health,
    # which is why it never yields "strong".
    module SandboxVerifier
      module_function

      def verify(token, device_public_key:, request_hash:, signals:)
        body_b64, sig = token.to_s.split(".", 2)
        return { verdict: "failed", reason: "malformed sandbox token" } if body_b64.blank? || sig.blank?
        return { verdict: "failed", reason: "sandbox token not signed by the device key" } unless Signature.valid?(device_public_key, sig, body_b64)
        data = JSON.parse(Signature.decode_b64url(body_b64, max: 2048))
        return { verdict: "failed", reason: "request_hash mismatch" } unless ActiveSupport::SecurityUtils.secure_compare(data["request_hash"].to_s, request_hash.to_s)
        return { verdict: "failed", reason: "token for another package" } unless data["package"] == PlayIntegrity.package || data["package"] == AppAttest.app_id.split(".", 2).last
        return { verdict: "failed", reason: "stale sandbox token" } if (Time.now.to_i - data["ts"].to_i).abs > 300
        s = signals || {}
        verdict = if s["hooked"] || s["frida"] then "failed"
                  elsif s["rooted"] then "basic"
                  else "device"
                  end
        { verdict:, reason: nil, sandbox: true }
      rescue JSON::ParserError, Signature::Invalid
        { verdict: "failed", reason: "unreadable sandbox token" }
      end
    end
  end
end
