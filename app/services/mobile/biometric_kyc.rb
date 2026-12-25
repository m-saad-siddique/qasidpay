# W12: biometric KYC from the app (SBP: wallets need biometric verification). Sandbox NADRA BVS.
#
#   GET  /mobile/kyc  -> a signed liveness session with random challenges (blink, turn_left, ...),
#                        bound to user + device, 10 minutes, single use
#   POST /mobile/kyc  -> selfie + liveness result + CNIC images -> banksim POST /v1/nadra/bvs
#                        (match + liveness verdict) -> KycService.submit!(biometric:) -> ops queue
#                        -> maker-checker tier change (unchanged).
# Images are only hashed and forwarded to the (simulated) NADRA; we store hashes + verdicts, never
# pixels (data minimisation; the face is sensitive biometric data).
module Mobile
  module BiometricKyc
    Error = Class.new(StandardError)
    CHALLENGES = %w[blink turn_left turn_right smile].freeze
    MAX_SELFIE = 2_000_000
    MAX_DOC = 3_000_000
    SESSION_TTL = 10.minutes
    module_function

    def verifier = Rails.application.message_verifier("mobile-liveness")

    def new_session(user, device)
      challenges = CHALLENGES.sample(3)
      { session: verifier.generate({ "u" => user.id, "d" => device.id, "c" => challenges, "j" => SecureRandom.urlsafe_base64(16) }, expires_in: SESSION_TTL),
        challenges:, expires_in: SESSION_TTL.to_i }
    end

    def submit!(user:, device:, identity:, liveness_session:, biometrics:)
      s = verifier.verified(liveness_session.to_s) or raise Error, "liveness session expired - start again"
      raise Error, "liveness session belongs to another device" unless s["u"] == user.id && s["d"] == device.id
      raise Error, "liveness session already used" unless Signature.fresh_nonce?(device.id, "lv_#{s['j']}")
      b = biometrics.to_h.stringify_keys
      selfie = jpeg!(b["selfie_jpeg_b64"], MAX_SELFIE, "selfie")
      front = jpeg!(b["document_front_jpeg_b64"], MAX_DOC, "CNIC front")
      back = b["document_back_jpeg_b64"].present? ? jpeg!(b["document_back_jpeg_b64"], MAX_DOC, "CNIC back") : "".b
      live = b["liveness"].to_h.stringify_keys
      passed = Array(live["passed"]).map(&:to_s) & CHALLENGES
      score = live["score"].to_f.clamp(0.0, 1.0)
      selfie_sha = OpenSSL::Digest::SHA256.hexdigest(selfie)
      doc_sha = OpenSSL::Digest::SHA256.hexdigest(front + back)
      cnic = identity.to_h.stringify_keys["cnic"].to_s
      result = bvs(cnic:, selfie:, selfie_sha:, doc_sha:, required: s["c"], passed:, score:)
      KycService.submit!(user:, params: identity.to_h.symbolize_keys, biometric: result)
    end

    def bvs(cnic:, selfie:, selfie_sha:, doc_sha:, required:, passed:, score:)
      res = BankClient.post("/v1/nadra/bvs", { cnic:, selfie_sha256: selfie_sha, selfie_bytes: selfie.bytesize, document_sha256: doc_sha,
                                               liveness: { required:, passed:, score: } }, idempotency_key: "bvs-#{selfie_sha[0, 32]}")
      { verdict: res["verdict"].to_s.presence_in(%w[verified face_mismatch liveness_failed not_found]) || "unavailable",
        match_score: res["match_score"]&.to_i, ref: res["ref"].to_s[0, 40], liveness_score: (score * 100).round,
        selfie_sha256: selfie_sha, document_sha256: doc_sha }
    rescue BankClient::Error
      { verdict: "unavailable", match_score: nil, ref: nil, liveness_score: (score * 100).round, selfie_sha256: selfie_sha, document_sha256: doc_sha }
    end

    def jpeg!(b64, max, what)
      raw = Base64.strict_decode64(b64.to_s)
      raise Error, "#{what} image is missing" if raw.empty?
      raise Error, "#{what} image is too large" if raw.bytesize > max
      raise Error, "#{what} must be a JPEG" unless raw.start_with?("\xFF\xD8\xFF".b)
      raw
    rescue ArgumentError
      raise Error, "#{what} image is not valid base64"
    end
  end
end
