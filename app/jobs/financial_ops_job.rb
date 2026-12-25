# W4 periodic work. One job class, one recurring entry per task (config/recurring.yml).
# Every task is safe to run twice at once: each item is re-checked under its row lock
# inside the service, and the money entries carry unique references.
class FinancialOpsJob < ApplicationJob
  queue_as :default

  TASKS = {
    "capture_expiry"      => -> { PaymentsService.expire_uncaptured! },       # void manual-capture auths after 7 days
    "card_hold_expiry"    => -> { expire_card_holds! },                       # same for raw card holds (CardsService)
    "subscriptions"       => -> { SubscriptionsService.run_due! },            # bill periods, retry failed charges (dunning)
    "invoice_reminders"   => -> { InvoicesService.send_reminders! },
    "standing_orders"     => -> { ScheduledTransfersService.run_due! },
    "dispute_deadlines"   => -> { DisputesService.expire_overdue! },          # no evidence by the due date = lost
    "merchant_risk"       => -> { Merchant.find_each.sum { |m| RiskEngine.score_merchant!(m) } },
    "session_reaper"      => -> { Session.reap_expired! },                    # W6: expired sessions + their open WebSockets
    "pii_shred"           => -> { AccountClosureService.shred_due! },         # W6: crypto-shred closed accounts after retention
    "reserve_rebalance"   => -> { Merchant.where("reserve_bps > 0").find_each.sum { |m| Account::MODES.sum { |mode| ReserveService.rebalance!(merchant: m, mode:) } } },
    "sanctions_rescreen"  => -> { SanctionsScreening.rescreen! },            # W8: everyone vs a new watchlist version
    "flow_anomaly"        => -> { FlowAnomaly.run! },                         # W8 bots: EWMA/z-score + mule fan-in/fan-out -> risk cases
    "canary_sweep"        => -> { CanaryAccount.sweep! },                     # W8 bots: postings to canary ledger accounts -> alarm
    "bot_nonce_cleanup"   => -> { BotNonce.cleanup! },                        # W8 bots: expired signature nonces / spent PoW ids
    "ledger_monitor"      => -> { LedgerMonitor.run_all! },                   # W8 layers: incremental invariants -> money-out freeze
    "merchant_breakers"   => -> { MerchantBreaker.sweep! },                   # W8 layers: refund / dispute ratios, payout failures
    "dual_control_expiry" => -> { DualControl.expire_due! },                  # W8 layers: held payouts nobody approved in 24 h
    "card_network_settle" => -> { CardNetworkSettlement.run_all! },           # W8 layers: pay the card scheme (stops while frozen)
  }.freeze

  def perform(task)
    fn = TASKS.fetch(task)
    return if %w[ledger_monitor merchant_breakers dual_control_expiry].include?(task) && !LayersSchema.ready?   # W8 layers rollout guard
    n = fn.call
    Rails.logger.info("[financial-ops] #{task}: #{n}")
  end

  def self.expire_card_holds!(now: Time.current)
    CardAuthorization.where(status: "held", payment_intent_id: nil).where("expires_at <= ?", now).find_each.count do |auth|
      CardsService.void!(auth:, reason: "expired")
      true
    end
  end
  private_class_method :expire_card_holds!
end
