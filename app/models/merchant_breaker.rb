# W8 layers: per-merchant circuit breaker (docs/upgrade/W8-parts/layers-controls.md).
#
# Trips on                                  window       default (ENV to tune)
#   refund velocity (attempted amount)      10 min       > Rs 50,000          BREAKER_REFUND_MINOR_10M
#   refund velocity (attempted count)       1 min        > 400 refunds        BREAKER_REFUNDS_PER_MIN
#   refund ratio (refunds / payments)       24 h         > 50 % and >= 50 refunds
#   dispute ratio (disputes / payments)     30 days      >= 1.5 % and >= 10 disputes (card-scheme
#                                                        excessive-chargeback programmes start at 1.5 %)
#   payout failure spike (bank rejects)     1 h          >= 3 failed payouts
#
# Open  -> refunds and payouts (on-demand, settlement batches, queued bank sends) are refused for
#          that merchant and book. Incoming payments are NEVER blocked (customers can still pay;
#          money arriving can only make the position safer).
# After the cool-down (15 min, doubled per consecutive trip, max 4 h) -> half_open: HALF_OPEN_PROBES
#          refunds are let through; a new trip re-opens it with the longer cool-down; when the
#          ratios are healthy again the sweep closes it. Payouts resume only when closed.
# Ops can reset it (single ops user, audited: it only lifts a merchant-level pause; the
# book-level money-out freeze needs two people).
#
# Velocity is counted at ADMISSION, under the breaker row lock, in its own short transaction
# BEFORE the refund transaction: parallel refunds are serialised on that row, so exactly the
# configured amount gets through, and the trip is committed even though the refund is refused.
class MerchantBreaker < ApplicationRecord
  class Open < BankingService::Error; end

  belongs_to :merchant
  belongs_to :reset_by, class_name: "User", optional: true

  def self.limit(name, default) = Integer(ENV.fetch("BREAKER_#{name}", default))
  def self.refund_minor_10m = limit("REFUND_MINOR_10M", 50_000_00)
  def self.refunds_per_min = limit("REFUNDS_PER_MIN", 400)
  REFUND_RATIO = 0.5
  REFUND_RATIO_MIN = 50
  DISPUTE_RATIO = 0.015
  DISPUTE_MIN = 10
  PAYOUT_FAILURES = 3
  COOLDOWN = 15.minutes
  MAX_COOLDOWN = 4.hours
  HALF_OPEN_PROBES = 3

  def self.for!(merchant, mode)
    find_by(merchant:, mode:) || transaction(requires_new: true) { create!(merchant:, mode:) }
  rescue ActiveRecord::RecordNotUnique
    find_by!(merchant:, mode:)
  end

  # ---- read side (payout paths) ----
  def self.payouts_paused?(merchant, mode)
    uncached { where(merchant_id: merchant.id, mode:).where.not(state: "closed").exists? }
  end

  def self.check_payout!(merchant, mode)
    raise Open, "payouts for #{merchant.name} are paused by a risk circuit breaker - our team is reviewing it" if merchant && payouts_paused?(merchant, mode)
  end

  # ---- refund admission ----
  # Returns nil (admitted) or raises Open. Runs in its own (short) transaction.
  def self.admit_refund!(merchant:, mode:, amount_minor:)
    br = for!(merchant, mode)
    refused = transaction(requires_new: true) do
      br = lock("FOR NO KEY UPDATE").find(br.id)
      now = Time.current
      if br.state == "open" && br.cooldown_until <= now
        br.assign_attributes(state: "half_open", probes_left: HALF_OPEN_PROBES, window_started_at: now, window_refunds: 0, window_refund_minor: 0)
      end
      why = nil
      if br.state == "open"
        why = "open: #{br.reason}"
      elsif br.state == "half_open" && br.probes_left <= 0
        why = "half-open: probe budget used, waiting for review"
      else
        if br.window_started_at.nil? || br.window_started_at < now - 10.minutes
          br.assign_attributes(window_started_at: now, window_refunds: 0, window_refund_minor: 0)
        end
        br.window_refunds += 1
        br.window_refund_minor += amount_minor.to_i
        per_min = br.window_started_at > now - 1.minute ? br.window_refunds : 0
        if br.window_refund_minor > refund_minor_10m
          why = br.trip!("refund_velocity_amount", { "refunded_minor_10m" => br.window_refund_minor, "limit" => refund_minor_10m }, save: false)
        elsif per_min > refunds_per_min
          why = br.trip!("refund_velocity_count", { "refunds_1m" => per_min, "limit" => refunds_per_min }, save: false)
        elsif br.state == "half_open"
          br.probes_left -= 1
        end
      end
      br.refused_count += 1 if why
      br.save!
      why
    end
    raise Open, "refunds for this account are paused by a risk circuit breaker (#{refused})" if refused
  end

  # Open the breaker (called with the row locked, or by the sweep under its own lock).
  def trip!(rule, details, save: true)
    consecutive = state == "half_open" || (tripped_at && tripped_at > 1.hour.ago)
    cool = consecutive ? [(cooldown_until - tripped_at) * 2, MAX_COOLDOWN].min : COOLDOWN
    now = Time.current
    assign_attributes(state: "open", reason: rule, details: details.merge("rule" => rule), tripped_at: now,
                      cooldown_until: now + cool, probes_left: 0, trips_count: trips_count + 1)
    save! if save
    OpsAlerts.raise!("merchant_breaker", key: "#{merchant_id}:#{mode}:#{trips_count}", severity: "high",
                     message: "Circuit breaker OPEN for #{merchant.name} (#{mode}): #{rule} #{details.to_json[0, 200]} - refunds and payouts paused")
    AuditLog.record!("risk.merchant_breaker_tripped", subject: merchant.public_id, user: nil, mode:, rule:, details:)
    StructuredEvents.emit("payment.merchant_breaker_tripped", merchant_id:, mode:, rule:)
    rule
  end

  def reset!(by:, note: nil)
    raise ArgumentError, "ops only" unless by&.ops?
    with_lock("FOR NO KEY UPDATE") do
      update!(state: "closed", reason: nil, probes_left: 0, window_started_at: nil, window_refunds: 0, window_refund_minor: 0,
              reset_by: by, reset_at: Time.current, tripped_at: nil, cooldown_until: nil)
    end
    AuditLog.record!("risk.merchant_breaker_reset", subject: merchant.public_id, user: by, mode:, note: note.to_s[0, 200])
    self
  end

  # ---- periodic evaluation (FinancialOpsJob "merchant_breakers", every minute) ----
  # Only merchants with refund / dispute / payout-failure activity are looked at; each ratio
  # is one indexed query per candidate. Returns the number of trips + closes.
  def self.sweep!(now: Time.current)
    n = 0
    candidates = (Refund.joins(:payment_intent).where(refunds: { created_at: (now - 24.hours).. }).distinct.pluck("payment_intents.merchant_id", "payment_intents.mode") +
                  Dispute.where(created_at: (now - 30.days)..).distinct.pluck(:merchant_id, :mode) +
                  BankTransfer.where(status: "failed", direction: "outbound").where(updated_at: (now - 1.hour)..).where.not(merchant_id: nil).distinct.pluck(:merchant_id, :mode)).uniq
    candidates += where.not(state: "closed").pluck(:merchant_id, :mode)
    candidates.uniq.each do |mid, mode|
      m = Merchant.find_by(id: mid) or next
      rule, details = evaluate(m, mode, now:)
      br = for!(m, mode)
      br.with_lock("FOR NO KEY UPDATE") do
        if rule && br.state == "closed"
          br.trip!(rule, details); n += 1
        elsif rule.nil? && br.state == "half_open" && br.tripped_at < now - COOLDOWN
          br.update!(state: "closed", reason: nil, probes_left: 0); n += 1
          AuditLog.record!("risk.merchant_breaker_closed", subject: m.public_id, user: nil, mode:)
        end
      end
    end
    n
  end

  def self.evaluate(m, mode, now: Time.current)
    pis = PaymentIntent.where(merchant_id: m.id, mode:)
    paid24 = pis.where(created_at: (now - 24.hours)..).where(status: %w[succeeded partially_refunded refunded]).count
    refunds24 = Refund.joins(:payment_intent).where(payment_intents: { merchant_id: m.id, mode: }).where(refunds: { created_at: (now - 24.hours).. }).count
    if refunds24 >= REFUND_RATIO_MIN && refunds24 > paid24 * REFUND_RATIO
      return ["refund_ratio", { "refunds_24h" => refunds24, "payments_24h" => paid24, "limit" => REFUND_RATIO }]
    end
    disputes30 = Dispute.where(merchant_id: m.id, mode:).where(created_at: (now - 30.days)..).count
    if disputes30 >= DISPUTE_MIN
      paid30 = pis.where(created_at: (now - 30.days)..).where(status: %w[succeeded partially_refunded refunded]).count
      return ["dispute_ratio", { "disputes_30d" => disputes30, "payments_30d" => paid30, "limit" => DISPUTE_RATIO }] if disputes30 >= paid30 * DISPUTE_RATIO
    end
    failed = BankTransfer.where(merchant_id: m.id, mode:, direction: "outbound", status: "failed").where(updated_at: (now - 1.hour)..)
                         .where("COALESCE(failure_reason, '') NOT LIKE 'not approved%'").count
    return ["payout_failures", { "failed_payouts_1h" => failed, "limit" => PAYOUT_FAILURES }] if failed >= PAYOUT_FAILURES
    nil
  end
end
