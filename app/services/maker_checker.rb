# Dangerous ops actions never run on one person's say-so (PCI DSS v4.0.1 6.5.4 /
# 7.2 separation of duties; SOX-style dual control). Flow:
#   request!  -> validated, audited, pending for 24 h
#   approve!  -> a different ops user; the action runs inside the same transaction
#                that marks the request executed (or the request is marked failed)
#   reject!   -> audited, nothing happens
module MakerChecker
  class Denied < StandardError; end
  module_function

  def request!(action:, params:, reason:, by:)
    raise Denied, "ops only" unless by.ops?
    params = normalize(action, params.to_h.stringify_keys)
    a = OpsApproval.create!(action:, params:, reason: reason.to_s.strip, requested_by: by)
    AuditLog.record!("ops.approval_requested", subject: a.public_id, user: by, action:, params:, reason: a.reason)
    a
  end

  def approve!(id, by:)
    raise Denied, "ops only" unless by.ops?
    a = OpsApproval.find(id)
    result = OpsApproval.transaction do
      a.lock!
      raise Denied, "already #{a.status}" unless a.status == "pending"
      raise Denied, "you requested this - a different ops user must approve" if a.requested_by_id == by.id
      raise Denied, "you cannot approve a change to your own account" if a.params["user_id"].present? && a.params["user_id"] == by.id   # W4
      # W8 appsec (az-mc-02): a ledger reversal moves money back into the accounts of the original
      # entry. The checker must not be one of the people it pays (own wallet or own merchant) -
      # four eyes means two INDEPENDENT people (PCI DSS 6.5.4 / 7.2 separation of duties).
      raise Denied, "you cannot approve a change to your own account (the reversal touches it)" if reversal_touches?(a, by)
      if a.expired?
        a.update!(status: "expired", decided_by: by, decided_at: Time.current)
        DualControl.cancel!(a, "approval expired") if a.action == "large_payout"   # W8 layers: give the reserved money back
        next a
      end
      begin
        out = OpsApproval.transaction(requires_new: true) { execute!(a, by:) }
        a.update!(status: "executed", decided_by: by, decided_at: Time.current, result: out)
      rescue Ledger::Error, BankingService::Error, ActiveRecord::RecordInvalid, ActiveRecord::RecordNotFound, ArgumentError => e
        a.update!(status: "failed", decided_by: by, decided_at: Time.current, result: { "error" => "#{e.class.name.demodulize}: #{e.message}"[0, 300] })
        DualControl.cancel!(a, "release failed") if a.action == "large_payout"   # W8 layers
      end
      a
    end
    AuditLog.record!("ops.approval_#{result.status}", subject: a.public_id, user: by, action: a.action, requested_by: a.requested_by_id, result: a.result)
    raise Denied, "request expired" if result.status == "expired"
    result
  rescue Denied => e
    AuditLog.record!("ops.approval_denied", subject: a&.public_id, user: by, reason: e.message)
    raise
  end

  def reject!(id, by:, note: nil)
    raise Denied, "ops only" unless by.ops?
    a = OpsApproval.find(id)
    OpsApproval.transaction do
      a.lock!
      raise Denied, "already #{a.status}" unless a.status == "pending"
      raise Denied, "you requested this - a different ops user must decide" if a.requested_by_id == by.id
      a.update!(status: "rejected", decided_by: by, decided_at: Time.current, result: { "note" => note.to_s[0, 200] })
      # W4: the KYC application goes back to the review queue (the maker can reject it or ask again)
      KycApplication.where(ops_approval_id: a.id, status: "pending_approval").update_all(status: "pending_review", updated_at: Time.current)
      DualControl.cancel!(a, "rejected by ops") if a.action == "large_payout"   # W8 layers: reserved money goes back
    end
    AuditLog.record!("ops.approval_rejected", subject: a.public_id, user: by, action: a.action, note: note.to_s[0, 200])
    a
  end

  # ---- validation at request time (the checker sees exactly what will happen) ----
  def normalize(action, p)
    case action
    when "freeze_clear"   # W8 layers: lift a money-out freeze (LedgerMonitor) - needs a second ops user
      f = MoneyOutFreeze.find(Integer(p["freeze_id"]))
      raise ArgumentError, "freeze #{f.id} is not active" unless f.status == "active"
      { "freeze_id" => f.id, "mode" => f.mode, "reason" => f.reason.to_s[0, 200], "violations" => f.violations_count }
    when "large_payout"
      raise ArgumentError, "large payouts are put on hold automatically (DualControl), not requested"
    when "ledger_reversal"
      e = JournalEntry.find(Integer(p["journal_entry_id"]))
      raise ArgumentError, "already reversed" if JournalEntry.exists?(mode: e.mode, reference: reversal_reference(e))
      { "journal_entry_id" => e.id, "reference" => e.reference, "mode" => e.mode }
    when "settlement_rerun"
      if p["batch_id"].present?
        b = SettlementBatch.find(Integer(p["batch_id"]))
        raise ArgumentError, "only failed batches can be re-run" unless b.status == "failed"
        { "batch_id" => b.id, "mode" => b.mode }
      else
        { "mode" => p["mode"].presence_in(Account::MODES) || raise(ArgumentError, "mode"), "business_date" => Date.current.iso8601 }
      end
    when "kyc_tier_change"
      u = User.find_by!(email_address: p["email"].to_s.strip.downcase)
      to = Integer(p["to_tier"])
      raise ArgumentError, "tier must be 0..2" unless User::LIMITS.key?(to)
      raise ArgumentError, "already tier #{to}" if u.kyc_tier == to
      out = { "user_id" => u.id, "email" => u.email_address, "from_tier" => u.kyc_tier, "to_tier" => to }
      if p["kyc_application_id"].present?   # W4: request raised from a KYC application
        app = KycApplication.find(Integer(p["kyc_application_id"]))
        raise ArgumentError, "application belongs to another user" unless app.user_id == u.id
        out["kyc_application_id"] = app.id
      end
      out
    else
      raise ArgumentError, "unknown action"
    end
  end

  def execute!(a, by: nil)
    p = a.params
    case a.action
    when "freeze_clear" then MoneyOutFreeze.clear!(p["freeze_id"], approval: a, by:)   # W8 layers
    when "large_payout" then DualControl.release!(a)                                    # W8 layers
    when "ledger_reversal" then reverse_entry!(JournalEntry.find(p["journal_entry_id"]), approval: a)
    when "settlement_rerun"
      if p["batch_id"] then SettlementService.rerun_batch!(p["batch_id"])
      else { "batches" => SettlementService.run!(mode: p["mode"]).map(&:id) }
      end
    when "kyc_tier_change"
      u = User.lock.find(p["user_id"])
      raise ArgumentError, "tier changed since the request (now #{u.kyc_tier})" unless u.kyc_tier == p["from_tier"]
      u.update!(kyc_tier: p["to_tier"])
      KycService.approved!(p["kyc_application_id"]) if p["kyc_application_id"]
      { "user_id" => u.id, "kyc_tier" => u.kyc_tier }
    end
  end

  def reversal_reference(entry) = "reversal:#{entry.id}"

  # W8 appsec: does the entry this approval would reverse touch an account owned by `user`
  # (their wallet / pots / card / credit accounts, or the accounts of a merchant they own)?
  def reversal_touches?(approval, user)
    return false unless approval.action == "ledger_reversal" && approval.params["journal_entry_id"]
    mine = Account.where(user_id: user.id).or(Account.where(merchant_id: Merchant.where(user_id: user.id).select(:id))).select(:id)
    Posting.where(journal_entry_id: approval.params["journal_entry_id"], account_id: mine).exists?
  end

  # Manual ledger adjustment = a NEW entry with every line flipped. History is never
  # edited; the unique reference makes a second reversal of the same entry impossible.
  def reverse_entry!(entry, approval:)
    lines = entry.postings.includes(:account).map do |p|
      p.direction == "debit" ? Ledger.credit(p.account, p.amount_minor) : Ledger.debit(p.account, p.amount_minor)
    end
    rev = Ledger.post!(kind: "adjustment_reversal", mode: entry.mode, reference: reversal_reference(entry),
      description: "Reversal of ##{entry.id} (#{entry.reference}) - approved #{approval.public_id}",
      metadata: { reverses_entry_id: entry.id, approval: approval.public_id, requested_by: approval.requested_by_id }, lines:)
    { "reversal_entry_id" => rev.id, "reference" => rev.reference }
  end
end
