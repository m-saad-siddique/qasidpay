# 3-D Secure-style step-up for ONLINE card payments at checkout (EMV 3DS idea:
# frictionless when low risk, challenge otherwise). The cardholder approves with a
# one-time code sent to their QasidPay app (the in-app "SMS"), or their TOTP.
# Codes are HMAC'd at rest, single-use, 3 attempts, 5 minutes.
module ThreeDsService
  Error = Class.new(StandardError)
  CHALLENGE_ABOVE = 2_000_00
  TTL = 5.minutes
  module_function

  # Frictionless below the threshold unless the card is set to always challenge
  # or the cardholder's account shows risk (frozen = declined anyway).
  def challenge_required?(card:, amount_minor:)
    amount_minor >= CHALLENGE_ABOVE || card.single_use? || (card.mode == "test" && amount_minor % 100 == 30)
  end

  def start!(card:, intent:)
    code = format("%06d", SecureRandom.random_number(1_000_000))
    ch = nil
    PaymentIntent.transaction(requires_new: true) do
      intent.lock!
      raise Error, "payment is #{intent.status}" unless %w[requires_payment requires_action].include?(intent.status)
      CardChallenge.where(payment_intent: intent, status: "pending").update_all(status: "superseded")
      ch = CardChallenge.create!(card:, payment_intent: intent, user: card.user, amount_minor: intent.amount_minor,
                                 code_digest: CardChallenge.digest(code), expires_at: TTL.from_now)
      intent.transition!("requires_action") if intent.status == "requires_payment"
      intent.save!
    end
    Notification.notify!(card.user, "security", "Card code #{code}: approve #{Books.fmt(intent.amount_minor)} at #{intent.merchant.name}",
                         "Card •••• #{card.last4}. Never share this code. Didn't try to pay? Freeze your card.")
    [ch, (code if card.mode == "test")]   # test mode shows the code on the challenge page (like a test ACS)
  end

  # Returns the confirmed intent, or raises.
  def complete!(challenge:, code: nil, totp: nil)
    passed = CardChallenge.transaction(requires_new: true) do
      challenge.lock!
      raise Error, "this check has expired - start again" unless challenge.live?
      ok = (code.present? && ActiveSupport::SecurityUtils.secure_compare(CardChallenge.digest(code.to_s.strip), challenge.code_digest)) ||
           (totp.present? && challenge.user.totp_enabled && challenge.user.verify_totp!(totp))
      challenge.attempts += 1
      challenge.status = ok ? "passed" : (challenge.attempts >= CardChallenge::MAX_ATTEMPTS ? "failed" : "pending")
      challenge.save!
      ok
    end
    unless passed
      raise Error, challenge.status == "failed" ? "too many wrong codes - the payment was not approved" : "wrong code, try again"
    end
    intent = challenge.payment_intent
    intent.update!(metadata: intent.metadata.merge("three_ds" => "passed"))
    PaymentsService.confirm!(intent:, customer: challenge.user, card: challenge.card)
  end
end
