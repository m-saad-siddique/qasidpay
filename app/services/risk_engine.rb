# Simple, explainable AML / fraud rules (rules first; ML later, with humans reviewing).
class RiskEngine
  Decision = Data.define(:action, :rule, :message)   # :allow | :review | :block
  ALLOW = Decision.new(action: :allow, rule: nil, message: nil)

  VELOCITY_MAX = 10           # transfers per user per minute
  STRUCTURING_WINDOW = 1.hour # many just-under-threshold transfers = "smurfing"

  # W8: `context` (BehaviourRisk::Context from the web/API controllers) adds the behavioural score;
  # it can answer :step_up (approve THIS transfer with a passkey/TOTP) as well as :block / :review.
  def self.assess_transfer(sender:, recipient:, amount_minor:, context: nil)
    recent, near = window_counts(sender)
    if recent >= VELOCITY_MAX
      return flag(sender, "velocity", "high", :block, "#{recent} transfers in the last minute", amount_minor:)
    end

    # W4 account takeover (checked before the review-only rules: block wins): a browser first seen < 24h ago, a payee never paid before, a
    # large amount. Each alone is normal; together it is the classic ATO cash-out pattern.
    if amount_minor >= ATO_AMOUNT && new_device?(sender) && recipient && !Transfer.where(sender_id: sender.id, recipient_id: recipient.id, status: "completed").exists?
      return flag(sender, "account_takeover", "high", :block, "new device + new payee + #{amount_minor / 100} PKR", amount_minor:, recipient_id: recipient.id)
    end

    if near >= 3 && amount_minor < User::STEP_UP_THRESHOLD
      return flag(sender, "structuring", "medium", :review, "#{near + 1} transfers just under the step-up threshold within 1h", amount_minor:)
    end

    if sender.created_at > 1.day.ago && amount_minor > 20_000_00
      return flag(sender, "new_account_large", "medium", :review, "account < 24h old sending a large amount", amount_minor:)
    end

    assess_behaviour(sender:, recipient:, amount_minor:, context:)
  end

  # W8 bots (docs/upgrade/W8-parts/bots.md): behavioural score -> block / step-up / review.
  def self.assess_behaviour(sender:, recipient:, amount_minor:, context:)
    return ALLOW unless context && recipient && BotGuard.enforce?
    sc = BehaviourRisk.score(sender:, recipient:, amount_minor:, context:)
    behaviour_decision(sender, sc, amount_minor:, recipient_id: recipient.id)
  end

  # W12: mobile wallet payment to a shop (counter QR). The behavioural score only (the P2P velocity /
  # structuring rules count transfers); the caller holds the payer's money-out lock
  # (Mobile::MoneyOutRisk.serialize!) so the velocity read is not check-then-act.
  def self.assess_merchant_payment(sender:, merchant:, amount_minor:, context:)
    return ALLOW unless context && merchant && BotGuard.enforce?
    sc = BehaviourRisk.score_merchant(sender:, merchant:, amount_minor:, context:)
    behaviour_decision(sender, sc, amount_minor:, merchant_id: merchant.id)
  end

  # W8 x web: money to a bank account (Raast beneficiary, withdrawal IBAN, standing order to a bank
  # payee). Behavioural score only; the caller holds the payer's wallet row lock or BehaviourRisk.serialize!.
  def self.assess_bank_payment(sender:, amount_minor:, context:, beneficiary: nil, iban_masked: nil)
    return ALLOW unless context && BotGuard.enforce?
    sc = BehaviourRisk.score_bank(sender:, amount_minor:, context:, beneficiary:, iban_masked:)
    behaviour_decision(sender, sc, amount_minor:, **(beneficiary ? { beneficiary_id: beneficiary.id } : { iban: iban_masked }))
  end

  def self.behaviour_decision(sender, sc, amount_minor:, **ids)
    msg = "behaviour score #{sc.points}: #{sc.reasons.join(', ')}"
    case sc.action
    when :block then flag(sender, "behaviour", "high", :block, msg, amount_minor:, **ids, score: sc.points, reasons: sc.reasons)
    when :review then flag(sender, "behaviour", "medium", :review, msg, amount_minor:, **ids, score: sc.points, reasons: sc.reasons)
    when :step_up
      BotGuard.step_up_required!(sender)
      Decision.new(action: :step_up, rule: "behaviour_step_up", message: "Confirm this payment with your passkey or 2FA code (#{sc.reasons.first(3).join(', ')})")
    else ALLOW
    end
  end

  # ---------------- W4 rules ----------------
  ATO_AMOUNT = 25_000_00
  CARD_TESTING_DECLINES = 5          # declines on one card in 10 minutes
  CARD_TESTING_MERCHANT = 15         # declines at one merchant name in 10 minutes (many cards)
  SHARED_DEVICE_USERS = 3            # one browser fingerprint behind 3+ accounts in 30 days

  def self.new_device?(user)
    d = user.devices.order(created_at: :desc).first
    return true if d.present? && d.created_at > 1.day.ago && user.devices.count > 1
    # W12: the request comes from a mobile device enrolled < 24 h ago while the user has others
    m = Current.mobile_device
    m.present? && m.user_id == user.id && m.created_at > 1.day.ago && user.mobile_devices.where.not(id: m.id).exists?
  end

  # Card testing: a fraudster tries stolen card numbers with small amounts and watches
  # what is declined. Called after every decline; freezes the card (the owner can
  # unfreeze in the app) and opens a case.
  def self.assess_card_decline(card, merchant_name:)
    window = 10.minutes.ago
    per_card = card.authorizations.where(status: "declined").where("created_at > ?", window).count
    if per_card >= CARD_TESTING_DECLINES && card.status == "active"
      card.update_columns(status: "frozen", updated_at: Time.current)
      alert = flag(card.user, "card_testing", "high", :block, "#{per_card} declines on card ••#{card.last4} in 10 min", card_id: card.id)
      Notification.notify!(card.user, "security", "Card ••#{card.last4} frozen", "Many declined attempts in a few minutes. Unfreeze it in Cards if this was you.")
      return alert
    end
    per_merchant = CardAuthorization.where(status: "declined", merchant_name:).where("created_at > ?", window).count
    if per_merchant >= CARD_TESTING_MERCHANT && !RiskAlert.where(rule: "card_testing_merchant", status: "open").where("details->>'merchant_name' = ?", merchant_name).exists?
      return flag(nil, "card_testing_merchant", "high", :review, "#{per_merchant} card declines at #{merchant_name} in 10 min", merchant_name:)
    end
    ALLOW
  end

  # Browser fingerprint (hash of stable request traits, no third-party script): the
  # same browser behind many accounts = mule farm / multi-accounting.
  def self.fingerprint(request)
    traits = [request.user_agent, request.headers["Accept-Language"], request.headers["Sec-CH-UA-Platform"], request.headers["Sec-CH-UA"]]
    OpenSSL::Digest::SHA256.hexdigest(traits.map(&:to_s).join("|"))
  end

  def self.assess_device(device)
    return ALLOW if device.fingerprint.blank?
    users = Device.where(fingerprint: device.fingerprint).where("created_at > ?", 30.days.ago).distinct.count(:user_id)
    return ALLOW if users < SHARED_DEVICE_USERS
    return ALLOW if RiskAlert.where(user: device.user, rule: "shared_device", status: "open").exists?
    flag(device.user, "shared_device", "medium", :review, "this browser signed in to #{users} different accounts in 30 days", device_id: device.id)
  end

  # Merchant risk score 0-100 from the last 30 days: dispute rate (card schemes act at
  # ~1%), refund rate, decline rate, account age. Stored on the merchant; >= 70 opens
  # a case and makes ReserveService hold more back.
  def self.score_merchant!(merchant, now: Time.current)
    pis = PaymentIntent.where(merchant:, mode: "live").where(created_at: (now - 30.days)..now)
    paid = pis.where.not(succeeded_at: nil).count
    disputes = Dispute.where(merchant:, mode: "live").where(created_at: (now - 30.days)..now).count
    refunded = pis.where(status: %w[refunded partially_refunded]).count
    failed = pis.where.not(failure_code: nil).count
    rate = ->(n) { paid.zero? ? 0.0 : n.to_f / paid }
    score = [rate.(disputes) * 100 * 30, rate.(refunded) * 100, (failed.to_f / [pis.count, 1].max) * 40,
             merchant.created_at > now - 30.days ? 15 : 0].sum.round.clamp(0, 100)
    merchant.update_columns(risk_score: score, updated_at: now)
    if score >= 70 && !RiskAlert.where(merchant:, rule: "merchant_risk", status: "open").exists?
      RiskAlert.create!(merchant:, rule: "merchant_risk", severity: "high", decision: "review",
                        details: { message: "merchant risk score #{score}", disputes:, refunded:, failed:, paid: })
    end
    score
  end

  # Both rules read the sender's last hour of transfers: one index-only scan of
  # (sender_id, created_at) INCLUDE (status, amount_minor) instead of two queries (W3).
  def self.window_counts(sender)
    lo, hi = (User::STEP_UP_THRESHOLD * 0.9).to_i, User::STEP_UP_THRESHOLD
    velocity = Transfer.sanitize_sql_array(["COUNT(*) FILTER (WHERE created_at > ?)", 1.minute.ago])
    structuring = Transfer.sanitize_sql_array(["COUNT(*) FILTER (WHERE amount_minor >= ? AND amount_minor < ?)", lo, hi])
    Transfer.where(sender_id: sender.id, status: "completed").where("created_at > ?", STRUCTURING_WINDOW.ago)
            .pick(Arel.sql(velocity), Arel.sql(structuring))
  end

  def self.flag(user, rule, severity, action, message, **details)
    alert = RiskAlert.create!(user:, rule:, severity:, decision: action == :block ? "blocked" : "review", details: details.merge(message:))
    RiskCasesService.attach!(alert) if severity == "high"
    Decision.new(action:, rule:, message:)
  end
end
