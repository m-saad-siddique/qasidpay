# W8 bots: behavioural risk score for one money-out action (P2P transfer), 0-100.
# Called by RiskEngine.assess_transfer when the caller passes a context (web, API and mobile controllers),
# by RiskEngine.assess_merchant_payment for wallet payments to a shop (score_merchant; web + mobile QR),
# and by RiskEngine.assess_bank_payment for money to a bank account (score_bank; Raast, withdrawals,
# standing orders to a bank payee). Every web money-out form builds its context with
# ApplicationController#money_out_context; the paths that are deliberately NOT scored are listed in
# docs/upgrade/W8-redteam.md ("Money-out paths and the behaviour score").
#
# Server-side signals (the attacker cannot see or fake them) dominate:
#   new_payee              never paid this payee before                                  15
#   new_payee_burst        2+ other NEW payees in the last hour (dispersal / fan-out)     25
#   payee_fan_in           3+ different people paid this payee in the last hour (mule)   25
#   payee_new_account      payee wallet is < 7 days old (and new to the sender)          10
#   new_payee_high_amount  >= Rs 10,000 to a new payee                                   15
#   amount_unusual         z >= 3 against this sender's EWMA (FlowStat)                  20
#   velocity_10m           5+ transfers in 10 min                                        15
#   risky_login            the session's sign-in looked like credential stuffing         35
#   new_device             session on a browser first seen < 24 h ago                    10
#   new_device_new_payee   ... and the payee is new or was first paid < 24 h ago         15
#   fresh_payee            payee first paid < 24 h ago                                   10
#   balance_drain          this + the last hour's sends >= half of the money             20
# Client hints (behaviour_controller.js, web only) are worth at most 15 and count ONLY when the
# server already has >= 15 points: they can sharpen a server suspicion, never create one.
#
#   >= 75 block (RiskAlert + case)   40-74 step-up (passkey / TOTP for THIS transfer)   < 40 allow
#   with a passed step-up a score >= 75 is allowed but leaves a review alert.
#
# Cost (it runs under the sender's wallet lock): known payee = ONE SQL round trip (3 index probes);
# the wallet row only for amounts >= Rs 1,000, the FlowStat row only for >= Rs 2,000; a NEW payee
# adds one more query (fan-out / fan-in). Measured in docs/upgrade/W8-parts/bots.md (A/B).
module BehaviourRisk
  STEP_UP_AT = 40
  BLOCK_AT = 75
  HINT_MAX = 15
  Context = Data.define(:channel, :session, :hint, :step_up_passed, :mode)
  Score = Data.define(:points, :reasons, :action)

  module_function

  def context(channel:, session:, hint: nil, step_up_passed: false, mode: "live")
    Context.new(channel:, session:, hint: parse_hint(hint), step_up_passed:, mode:)
  end

  def parse_hint(raw)
    return nil if raw.blank? || raw.to_s.bytesize > 400
    h = JSON.parse(raw.to_s)
    return nil unless h.is_a?(Hash)
    %w[t k km ks p pm f wd].index_with { |k| h[k].is_a?(Numeric) ? h[k].to_i.clamp(0, 10_000_000) : nil }.compact
  rescue JSON::ParserError
    nil
  end

  # Always: is the payee known, 10-min velocity, the last hour's sends (3 index probes).
  def signals(sender, recipient, now: Time.current)
    sql = ActiveRecord::Base.sanitize_sql_array([<<~SQL, s: sender.id, r: recipient.id, m10: now - 10.minutes, h1: now - 1.hour])
      SELECT (SELECT MIN(created_at) FROM transfers WHERE sender_id = :s AND recipient_id = :r AND status = 'completed') AS first_paid,
             (SELECT COUNT(*) FROM transfers WHERE sender_id = :s AND created_at > :m10) AS recent_10m,
             (SELECT COALESCE(SUM(amount_minor), 0) FROM transfers WHERE sender_id = :s AND status = 'completed' AND created_at > :h1) AS sent_1h
    SQL
    ActiveRecord::Base.connection.select_one(sql)
  end

  # Only for a NEW payee (rare on the hot path): fan-out burst and the payee's fan-in.
  def new_payee_signals(sender, recipient, now: Time.current)
    sql = ActiveRecord::Base.sanitize_sql_array([<<~SQL, s: sender.id, r: recipient.id, h1: now - 1.hour])
      SELECT (SELECT COUNT(DISTINCT t.recipient_id) FROM transfers t
               WHERE t.sender_id = :s AND t.status = 'completed' AND t.created_at > :h1 AND t.recipient_id <> :r
                 AND NOT EXISTS (SELECT 1 FROM transfers p WHERE p.sender_id = :s AND p.recipient_id = t.recipient_id
                                                         AND p.status = 'completed' AND p.created_at <= :h1)) AS new_payees_1h,
             (SELECT COUNT(DISTINCT sender_id) FROM transfers WHERE recipient_id = :r AND status = 'completed' AND created_at > :h1) AS payee_senders
    SQL
    ActiveRecord::Base.connection.select_one(sql)
  end

  def score(sender:, recipient:, amount_minor:, context:)
    s = signals(sender, recipient)
    first_paid = s["first_paid"] && ActiveRecord::Type::DateTime.new.cast(s["first_paid"])
    new_payee = first_paid.nil?
    fresh_payee = !new_payee && first_paid > 24.hours.ago
    r = []
    r << ["fresh_payee", 10] if fresh_payee
    if new_payee
      n = new_payee_signals(sender, recipient)
      r << ["new_payee", 15]
      r << ["new_payee_burst", 25] if n["new_payees_1h"].to_i >= 2
      r << ["payee_fan_in", 25] if n["payee_senders"].to_i >= 3
      r << ["payee_new_account", 10] if recipient.created_at > 7.days.ago
      r << ["new_payee_high_amount", 15] if amount_minor >= 10_000_00
    end
    finish(r, s, sender:, amount_minor:, context:, new_or_fresh: new_payee || fresh_payee)
  end

  # W12: a wallet payment to a MERCHANT (mobile counter-QR pay). Same score and thresholds; the
  # payee history comes from payment_intents, and velocity / the last hour's money-out count BOTH
  # transfers and wallet payments. Fan-in is left out: many payers is what a shop is. A known shop
  # costs ONE SQL round trip, like a known person.
  PAID_STATUSES = %w[succeeded requires_capture partially_refunded refunded].freeze
  def merchant_signals(sender, merchant, now: Time.current)
    sql = ActiveRecord::Base.sanitize_sql_array([<<~SQL, s: sender.id, m: merchant.id, ok: PAID_STATUSES, m10: now - 10.minutes, h1: now - 1.hour])
      SELECT (SELECT MIN(created_at) FROM payment_intents WHERE customer_id = :s AND merchant_id = :m AND status IN (:ok)) AS first_paid,
             (SELECT COUNT(*) FROM transfers WHERE sender_id = :s AND created_at > :m10)
               + (SELECT COUNT(*) FROM payment_intents WHERE customer_id = :s AND created_at > :m10) AS recent_10m,
             (SELECT COALESCE(SUM(amount_minor), 0) FROM transfers WHERE sender_id = :s AND status = 'completed' AND created_at > :h1)
               + (SELECT COALESCE(SUM(amount_minor), 0) FROM payment_intents WHERE customer_id = :s AND status IN (:ok) AND created_at > :h1) AS sent_1h
    SQL
    ActiveRecord::Base.connection.select_one(sql)
  end

  def score_merchant(sender:, merchant:, amount_minor:, context:)
    s = merchant_signals(sender, merchant)
    first_paid = s["first_paid"] && ActiveRecord::Type::DateTime.new.cast(s["first_paid"])
    new_payee = first_paid.nil?
    fresh_payee = !new_payee && first_paid > 24.hours.ago
    r = []
    r << ["fresh_payee", 10] if fresh_payee
    if new_payee
      r << ["new_payee", 15]
      r << ["payee_new_account", 10] if merchant.created_at > 7.days.ago
      r << ["new_payee_high_amount", 15] if amount_minor >= 10_000_00
    end
    finish(r, s, sender:, amount_minor:, context:, new_or_fresh: new_payee || fresh_payee)
  end

  # W8 x web: money to a BANK account. Payee history = this user's completed outbound bank transfers
  # to the same saved beneficiary (Raast) or, for a typed-in withdrawal IBAN, the same masked IBAN.
  # A beneficiary saved < 24 h ago counts as fresh (add a payee, empty the wallet into it at once is
  # the classic cash-out). Velocity / the last hour count transfers, wallet payments AND bank sends.
  # Fan-in is not scored: another user's payees are encrypted per user. Known payee = ONE SQL round
  # trip, as for people and shops.
  def bank_signals(sender, beneficiary_id:, iban_masked:, now: Time.current)
    payee = beneficiary_id ? "beneficiary_id = :b" : "beneficiary_id IS NULL AND iban_masked = :im"
    sql = ActiveRecord::Base.sanitize_sql_array([<<~SQL, s: sender.id, b: beneficiary_id, im: iban_masked.to_s, ok: PAID_STATUSES, m10: now - 10.minutes, h1: now - 1.hour])
      SELECT (SELECT MIN(created_at) FROM bank_transfers WHERE user_id = :s AND direction = 'outbound' AND status = 'completed' AND #{payee}) AS first_paid,
             (SELECT COUNT(*) FROM transfers WHERE sender_id = :s AND created_at > :m10)
               + (SELECT COUNT(*) FROM payment_intents WHERE customer_id = :s AND created_at > :m10)
               + (SELECT COUNT(*) FROM bank_transfers WHERE user_id = :s AND direction = 'outbound' AND created_at > :m10) AS recent_10m,
             (SELECT COALESCE(SUM(amount_minor), 0) FROM transfers WHERE sender_id = :s AND status = 'completed' AND created_at > :h1)
               + (SELECT COALESCE(SUM(amount_minor), 0) FROM payment_intents WHERE customer_id = :s AND status IN (:ok) AND created_at > :h1)
               + (SELECT COALESCE(SUM(amount_minor), 0) FROM bank_transfers WHERE user_id = :s AND direction = 'outbound' AND status <> 'failed' AND created_at > :h1) AS sent_1h
    SQL
    ActiveRecord::Base.connection.select_one(sql)
  end

  # `beneficiary`: a saved Raast/IBAN payee; else `iban_masked` (withdrawal to a typed IBAN).
  def score_bank(sender:, amount_minor:, context:, beneficiary: nil, iban_masked: nil)
    s = bank_signals(sender, beneficiary_id: beneficiary&.id, iban_masked:)
    first_paid = s["first_paid"] && ActiveRecord::Type::DateTime.new.cast(s["first_paid"])
    new_payee = first_paid.nil?
    fresh_payee = !new_payee && (first_paid > 24.hours.ago || beneficiary&.created_at.to_i > 1.day.ago.to_i)
    r = []
    r << ["fresh_payee", 10] if fresh_payee
    if new_payee
      r << ["new_payee", 15]
      if beneficiary
        r << ["payee_new_account", 10] if beneficiary.created_at > 1.day.ago   # saved today, paid at once
        others = Beneficiary.where(user_id: sender.id, created_at: 1.hour.ago..).where.not(id: beneficiary.id).count
        r << ["new_payee_burst", 25] if others >= 2
      end
      r << ["new_payee_high_amount", 15] if amount_minor >= 10_000_00
    end
    finish(r, s, sender:, amount_minor:, context:, new_or_fresh: new_payee || fresh_payee)
  end

  # One payer's scored money-out decisions are serialised by a transaction-level advisory lock
  # (PgBouncer-safe, released at commit) where no wallet row lock is taken before the score: the
  # velocity / last-hour reads would otherwise be check-then-act across parallel requests.
  LOCK_NS = 0x51_0012   # pg_advisory_xact_lock(key1 = this namespace, key2 = user id); shared with Mobile::MoneyOutRisk
  def serialize!(user)
    ActiveRecord::Base.connection.execute(ActiveRecord::Base.sanitize_sql_array(["SELECT pg_advisory_xact_lock(?, ?)::text", LOCK_NS, user.id]))
  end

  # Shared tail: velocity, unusual amount, the session/device, balance drain, client hints, action.
  # `context.session` is a web/API Session or, for the app, a Mobile::RiskSession (same methods).
  def finish(r, s, sender:, amount_minor:, context:, new_or_fresh:)
    r << ["velocity_10m", 15] if s["recent_10m"].to_i >= 5
    if amount_minor >= 2_000_00   # small amounts never count as unusual: skip the FlowStat read
      stat = FlowStat.find_by(subject_type: "user", subject_id: sender.id, metric: "amount")
      r << ["amount_unusual", 20] if stat && stat.z_for(amount_minor) >= 3
    end
    if (sess = context.session)
      r << ["risky_login", 35] if sess.respond_to?(:bot_risk) && sess.bot_risk.to_i >= 40
      if sess.try(:new_device) && sess.device&.created_at.to_i > 1.day.ago.to_i
        r << ["new_device", 10]
        r << ["new_device_new_payee", 15] if new_or_fresh   # cooling-off: new browser/phone + new payee = classic ATO cash-out
      end
    end
    if amount_minor >= 1_000_00   # >= half the money out within 1 h (wallet read only for real amounts)
      sent = s["sent_1h"].to_i
      balance = sender.wallet(context.mode).balance_minor
      r << ["balance_drain", 20] if (sent + amount_minor) * 2 >= balance + sent
    end
    server = r.sum(&:last)
    hint = hint_points(context)
    if server >= 15 && hint.any?
      r.concat(hint)
    end
    points = r.sum(&:last).clamp(0, 100)
    action = if points >= BLOCK_AT then context.step_up_passed ? :review : :block
             elsif points >= STEP_UP_AT then context.step_up_passed ? :allow : :step_up
             else :allow
             end
    Score.new(points:, reasons: r.map(&:first), action:)
  end

  def hint_points(context)
    return [] unless context.channel == "web"
    h = context.hint
    return [["no_client_signals", 5]] if h.nil?   # a real browser with JS always posts one
    r = []
    r << ["automation_flag", 10] if h["wd"].to_i == 1
    r << ["instant_fill", 8] if h["t"].to_i < 1_500
    r << ["robotic_typing", 5] if h["k"].to_i >= 4 && h["ks"].to_i < 4
    total = 0
    r.take_while { |_, p| (total += p) <= HINT_MAX }.presence || r.first(1)
  end
end
