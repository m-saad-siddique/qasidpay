# End-of-day settlement: pay each merchant what we owe them.
# The UNIQUE (merchant, mode, business_date) index makes a double run harmless.
#
#   daily merchants:   recover any receivable from pending, then pay out pending
#   instant merchants: their money is already settled (InstantSettlementService);
#                      the daily run sweeps the settled balance to their bank
# W4: honours payout_schedule + rolling reserve (PayoutsService / ReserveService).
# Each payout also gets an on-chain batch receipt (kind "batch") on QasidChain.
module SettlementService
  MIN_PAYOUT = 100_00
  module_function

  def run!(mode:, business_date: Date.current)
    # W8 layers: the book is frozen (LedgerMonitor) -> no settlement payouts until two ops clear it
    if LayersSchema.ready? && MoneyOutFreeze.active?(mode)
      OpsAlerts.raise!("settlement_frozen", key: "#{mode}:#{business_date}", message: "Settlement #{mode} #{business_date} skipped: money out is frozen")
      return []
    end
    Merchant.find_each.map do |m|
      InstantSettlementService.recover_receivable_from_pending!(merchant: m, mode:, business_date:) unless m.instant_settlement?
      # W4: payout schedule (daily | weekly | manual), frozen merchants are held, and the
      # rolling reserve is topped up first so reserved money is never in "net".
      next nil if m.frozen_merchant? || !PayoutsService.due_today?(m, business_date) || (LayersSchema.ready? && MerchantBreaker.payouts_paused?(m, mode))   # W8: breaker
      ReserveService.rebalance!(merchant: m, mode:)
      source = m.instant_settlement? ? m.settled_account(mode) : m.pending_account(mode)
      net = source.current_balance_minor
      # W1: batch row + ledger reservation + bank transfer row commit together or not
      # at all (no "paying" batch without a payout, no payout without its batch). The
      # bank call itself runs in BankPayoutJob, enqueued only after this commits.
      SettlementBatch.transaction(requires_new: true) do
        batch = SettlementBatch.create!(merchant: m, mode:, business_date:, net_minor: net,
          payments_count: PaymentIntent.where(merchant: m, mode:, status: %w[succeeded partially_refunded]).where(succeeded_at: business_date.all_day).count,
          status: net >= MIN_PAYOUT ? "paying" : "empty")
        if net >= MIN_PAYOUT
          bt = BankingService.start_payout!(source:, amount_minor: net, iban: m.settlement_iban || "PK00QASD0000000000000000", mode:, merchant: m)
          batch.update!(bank_transfer: bt)
          InstantSettlementService.queue_receipt!(kind: "batch", merchant: m, mode:, entry: bt.journal_entry, amount: net, origin_at: bt.journal_entry.created_at)
        end
        batch
      end
    rescue ActiveRecord::RecordNotUnique
      SettlementBatch.find_by(merchant: m, mode:, business_date:)   # already settled today
    rescue BankingService::Error => e
      OpsAlerts.raise!("settlement_failed", key: "#{m.id}:#{mode}:#{business_date}", message: "Settlement for #{m.name} not started: #{e.message}")
      nil
    end.compact
  end

  # W1 maker-checker: pay a FAILED batch again (the failed payout already returned
  # the money to the merchant's balance with a reversal entry). Atomic like run!.
  def rerun_batch!(batch_id)
    SettlementBatch.transaction(requires_new: true) do
      batch = SettlementBatch.lock.find(batch_id)
      raise BankingService::Error, "batch is #{batch.status}, only failed batches can be re-run" unless batch.status == "failed"
      m = batch.merchant
      source = m.instant_settlement? ? m.settled_account(batch.mode) : m.pending_account(batch.mode)
      old = batch.bank_transfer_id
      bt = BankingService.start_payout!(source:, amount_minor: batch.net_minor, iban: m.settlement_iban || "PK00QASD0000000000000000", mode: batch.mode, merchant: m)
      batch.update!(status: "paying", bank_transfer: bt)
      { "batch_id" => batch.id, "new_bank_transfer" => bt.public_id, "previous_bank_transfer_id" => old, "amount_minor" => batch.net_minor }
    end
  end

  # W1: batches stuck in "paying" are healed (bank already answered) or alerted.
  STUCK_AFTER = 30.minutes
  def watchdog!(now: Time.current)
    SettlementBatch.where(status: "paying").where("updated_at < ?", now - STUCK_AFTER).includes(:bank_transfer, :merchant).find_each.map do |b|
      bt = b.bank_transfer
      if bt && %w[completed failed].include?(bt.status)
        b.update!(status: bt.status == "completed" ? "paid" : "failed")
        AuditLog.record!("settlement.watchdog_healed", subject: "batch:#{b.id}", user: nil, status: b.status)
        [b.id, :healed]
      else
        OpsAlerts.raise!("settlement_stuck", key: b.id,
          message: "#{b.merchant.name} #{b.mode} batch #{b.business_date} in 'paying' since #{b.updated_at.utc.iso8601}#{bt ? " (bank transfer #{bt.public_id} #{bt.status}, ref #{bt.external_ref || 'none'})" : ' with NO bank transfer'}")
        [b.id, :alerted]
      end
    end
  end
end
