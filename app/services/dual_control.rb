# W8 layers: dual control ("four eyes") on large money-out (docs/upgrade/W8-parts/layers-controls.md).
#
# An on-demand withdrawal, Raast send or merchant payout of THRESHOLD or more - or one that takes the
# owner's on-demand money-out in the last 24 h above THRESHOLD (anti-structuring: ten Rs 60,000
# payouts are as large as one Rs 600,000 payout) - is not sent. Instead:
#
#   hold     "bank:<bt>:start"   Dr wallet-or-merchant / Cr payouts:in_flight   (the money is reserved
#            exactly like any payout), bank_transfers.status = 'awaiting_approval', an ops_approvals
#            row "large_payout" (requested_by = the customer / merchant owner). BankPayoutJob is
#            queued but waits (retries) while the transfer is held: the bank never sees it.
#   approve  a DIFFERENT ops user who does not own the paying account: status -> 'pending', the
#            waiting job sends it on its next attempt. A deferred DB trigger refuses this transition
#            without that executed approval (no code path - not even raw SQL from the app role -
#            can release a held payout on one person's say-so).
#   reject / expire (24 h)
#            "bank:<bt>:reverse"  Dr payouts:in_flight / Cr source   (same entry as a bank-failed
#            payout) (+ "payout_fee:<bt>:refund" Dr revenue:fees / Cr source for an instant fee),
#            status -> 'failed'.
#
# Race safety: the 24 h sum is read under a per-owner transaction advisory lock (check-then-act
# under the lock, rule 5), one approval per held transfer (unique index), approve/reject lock the
# approval row, the release is a conditional UPDATE ... WHERE status = 'awaiting_approval'.
# Settlement batches (scheduled, to the merchant's verified settlement IBAN) are not held; the
# freeze and the merchant circuit breaker still apply to them.
module DualControl
  class Held < StandardError; end
  module_function

  def threshold_minor = Integer(ENV.fetch("DUAL_CONTROL_THRESHOLD_MINOR", 500_000_00))
  WINDOW = 24.hours
  HELD_NOTICE = "This amount needs a second approval by our team before it leaves (large payouts are checked by two people). The money is reserved; you will be notified."
  LOCK_NS = { user: 71_01, merchant: 71_02 }.freeze

  # Called inside BankingService.start_payout!'s transaction, BEFORE the transfer row exists.
  def needs_approval?(amount_minor:, mode:, user: nil, merchant: nil)
    kind, owner_id = merchant ? [:merchant, merchant.id] : [:user, user&.id]
    return false unless owner_id
    BankTransfer.connection.execute(BankTransfer.sanitize_sql_array(["SELECT pg_advisory_xact_lock(?, ?)::text", LOCK_NS.fetch(kind), owner_id]))
    return true if amount_minor >= threshold_minor
    recent = BankTransfer.uncached do
      BankTransfer.where(mode:, direction: "outbound", on_demand: true, (merchant ? :merchant_id : :user_id) => owner_id)
                  .where(created_at: WINDOW.ago..).where.not(status: %w[failed awaiting_approval]).sum(:amount_minor)
    end
    recent + amount_minor > threshold_minor
  end

  def requester_for(bt)
    bt.user || bt.merchant&.user || bt.merchant&.platform&.user or
      raise BankingService::Error, "a payout this large needs a named person to request it"
  end

  # Inside the same transaction as the hold entry.
  def request!(bt)
    who = requester_for(bt)
    a = OpsApproval.create!(action: "large_payout", requested_by: who,
      reason: "#{Books.fmt(bt.amount_minor)} to #{bt.iban_masked} is above the dual-control limit (#{Books.fmt(threshold_minor)} per 24 h)",
      params: { "bank_transfer_id" => bt.id, "public_id" => bt.public_id, "amount_minor" => bt.amount_minor, "mode" => bt.mode,
                "iban_masked" => bt.iban_masked, "user_id" => who.id, "merchant_id" => bt.merchant_id }.compact)
    AuditLog.record!("payout.held_for_approval", subject: bt.public_id, user: who, approval: a.public_id, amount_minor: bt.amount_minor)
    StructuredEvents.emit("payment.payout_held", bank_transfer_id: bt.id, approval_id: a.id, amount_minor: bt.amount_minor, mode: bt.mode)
    a
  end

  # MakerChecker.execute!("large_payout"): release the held transfer to the bank job.
  def release!(approval)
    n = BankTransfer.where(id: approval.params.fetch("bank_transfer_id"), status: "awaiting_approval")
                    .update_all(status: "pending", updated_at: Time.current)
    raise ArgumentError, "payout is no longer awaiting approval" unless n == 1
    { "bank_transfer" => approval.params["public_id"], "released" => true }
  end

  # Reject / expiry: give the reserved money back (a NEW entry, like a bank-failed payout).
  def cancel!(approval, why)
    bt = BankTransfer.lock.find_by(id: approval.params["bank_transfer_id"])
    return nil unless bt&.status == "awaiting_approval"
    source = Account.find(bt.journal_entry.metadata.fetch("source_account_id"))
    entry = Ledger.post!(kind: "payout_reversal", mode: bt.mode, reference: "bank:#{bt.public_id}:reverse",
      description: "Payout not approved (#{why}) – funds returned",
      lines: [Ledger.debit(Account.system!("payouts:in_flight", bt.mode), bt.amount_minor), Ledger.credit(source, bt.amount_minor)])
    if bt.fee_minor.positive?   # an instant payout's fee is given back too
      Ledger.post!(kind: "payout_fee_refund", mode: bt.mode, reference: "payout_fee:#{bt.public_id}:refund", description: "Instant payout fee returned",
                   lines: [Ledger.debit(Account.system!("revenue:fees", bt.mode), bt.fee_minor), Ledger.credit(source, bt.fee_minor)])
    end
    bt.update!(status: "failed", failure_reason: "not approved: #{why}", completion_entry: entry)
    Event.emit!("payout.failed", mode: bt.mode, merchant: bt.merchant, data: { id: bt.public_id, amount: bt.amount_minor, status: "failed" }) if bt.merchant
    entry
  end

  # FinancialOpsJob "dual_control_expiry": held payouts nobody decided within OpsApproval::TTL.
  def expire_due!(now: Time.current)
    OpsApproval.where(action: "large_payout", status: "pending").where("expires_at <= ?", now).pluck(:id).count do |id|
      OpsApproval.transaction do
        a = OpsApproval.lock.find(id)
        next false unless a.status == "pending"
        cancel!(a, "approval expired")
        a.update!(status: "expired", result: { "note" => "expired after #{OpsApproval::TTL.inspect}" })
        true
      end
    end
  end
end
