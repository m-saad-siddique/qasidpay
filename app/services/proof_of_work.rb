# W8 bots: Hashcash-style proof-of-work for anonymous, expensive endpoints
# (sign-up, login after failures, payment-link attempts, guest card payments, API token after failures).
#
#   challenge = ProofOfWork.issue(scope: "login", bits: 14)
#     -> a server-SIGNED token (MessageVerifier, purpose :pow) carrying a random id, the scope,
#        the difficulty and an expiry (2 min). Nothing is stored when it is issued.
#   the client finds a nonce with  SHA-256("#{challenge}:#{nonce}")  starting with `bits` zero bits
#     (pow_controller.js does it with Web Crypto; ~2^bits hashes on average)
#   ProofOfWork.verify(challenge, nonce, scope:, min_bits:) on the server:
#     signature ok, scope matches, not expired, difficulty >= what is required NOW (adaptive),
#     the hash really has the zero bits, and the challenge id was never used (BotGuard.claim_once).
#
# Like Hashcash (Back 2002), ALTCHA / Friendly Captcha: no third party, no tracking, no image
# puzzle. It does not stop a determined bot - it prices every attempt (CPU seconds), and the price
# rises under attack. Server-side detections (BehaviourRisk, FlowAnomaly) do the stopping.
module ProofOfWork
  TTL = 2.minutes
  Result = Data.define(:ok, :reason)

  module_function

  def verifier = (@verifier ||= Rails.application.message_verifier(:w8_pow))

  def issue(scope:, bits:, now: Time.current)
    verifier.generate({ "i" => SecureRandom.hex(12), "s" => scope.to_s, "d" => Integer(bits), "e" => (now + TTL).to_i })
  end

  def bits_of(challenge)
    verifier.verified(challenge.to_s)&.fetch("d", nil)
  rescue StandardError
    nil
  end

  def leading_zero_bits(bytes)
    n = 0
    bytes.each_byte do |b|
      if b.zero? then n += 8
      else
        n += 7 - Math.log2(b).floor
        break
      end
    end
    n
  end

  def verify(challenge, nonce, scope:, min_bits:, now: Time.current)
    return Result.new(ok: false, reason: "missing") if challenge.blank? || nonce.blank?
    return Result.new(ok: false, reason: "malformed") if challenge.to_s.bytesize > 600 || nonce.to_s.bytesize > 40
    data = begin
      verifier.verified(challenge.to_s)
    rescue StandardError
      nil
    end
    return Result.new(ok: false, reason: "bad_signature") unless data.is_a?(Hash)
    return Result.new(ok: false, reason: "wrong_scope") unless data["s"] == scope.to_s
    return Result.new(ok: false, reason: "expired") if data["e"].to_i < now.to_i
    return Result.new(ok: false, reason: "too_easy") if data["d"].to_i < min_bits
    digest = OpenSSL::Digest::SHA256.digest("#{challenge}:#{nonce}")
    return Result.new(ok: false, reason: "wrong_answer") if leading_zero_bits(digest) < data["d"].to_i
    return Result.new(ok: false, reason: "replayed") unless BotGuard.claim_once("pow", data["i"], ttl: TTL + 1.minute)
    Result.new(ok: true, reason: nil)
  end

  # Reference solver (tests, red-team harness): what a bot that DOES pay the price runs.
  def solve(challenge, bits)
    nonce = 0
    nonce += 1 while leading_zero_bits(OpenSSL::Digest::SHA256.digest("#{challenge}:#{nonce}")) < bits
    nonce.to_s
  end
end
