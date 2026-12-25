require "test_helper"

class MakerCheckerTest < ActiveSupport::TestCase
  setup do
    @maker = user("Maker Ops").tap { _1.update!(role: "ops") }
    @checker = user("Checker Ops").tap { _1.update!(role: "ops") }
  end

  def transfer_entry(amount = 1_000_00)
    a, b = user, user
    fund(a, 5_000_00)
    [TransfersService.send_money!(sender: a, recipient_handle: b.email_address, amount_minor: amount, mode: "live").journal_entry, a, b]
  end

  test "ledger reversal: requested by one, executed only when a different ops user approves" do
    entry, a, b = transfer_entry
    req = MakerChecker.request!(action: "ledger_reversal", params: { journal_entry_id: entry.id }, reason: "customer sent to wrong wallet", by: @maker)
    assert_equal "pending", req.status
    assert_equal 4_000_00, a.wallet.reload.balance_minor

    err = assert_raises(MakerChecker::Denied) { MakerChecker.approve!(req.id, by: @maker) }
    assert_match(/different ops user/, err.message)
    assert_equal "pending", req.reload.status

    done = MakerChecker.approve!(req.id, by: @checker)
    assert_equal "executed", done.status
    rev = JournalEntry.find(done.result["reversal_entry_id"])
    assert_equal "reversal:#{entry.id}", rev.reference
    assert_equal entry.id, rev.metadata["reverses_entry_id"]
    assert_equal 5_000_00, a.wallet.reload.balance_minor
    assert_equal 0, b.wallet.reload.balance_minor
    assert entry.reload.persisted?          # history untouched: a NEW entry
    %w[ops.approval_requested ops.approval_denied ops.approval_executed].each { |act| assert AuditLog.exists?(action: act), act }
    assert LedgerVerifier.call(mode: "live").checks[:trial_balance]

    # the same entry cannot be reversed twice
    assert_raises(ArgumentError) { MakerChecker.request!(action: "ledger_reversal", params: { journal_entry_id: entry.id }, reason: "double reversal attempt", by: @maker) }
  end

  test "the database itself refuses requester == approver" do
    req = MakerChecker.request!(action: "kyc_tier_change", params: { email: user.email_address, to_tier: 1 }, reason: "downgrade after review", by: @maker)
    assert_raises(ActiveRecord::StatementInvalid) do
      OpsApproval.where(id: req.id).update_all(status: "executed", decided_by_id: @maker.id)
    end
  end

  test "a reversal that would overdraw fails cleanly and is recorded as failed" do
    entry, _a, b = transfer_entry
    c = user
    TransfersService.send_money!(sender: b, recipient_handle: c.email_address, amount_minor: 600_00, mode: "live")  # b spent part of it
    req = MakerChecker.request!(action: "ledger_reversal", params: { journal_entry_id: entry.id }, reason: "wrong recipient, late notice", by: @maker)
    done = MakerChecker.approve!(req.id, by: @checker)
    assert_equal "failed", done.status
    assert_match(/InsufficientFunds/, done.result["error"])
    refute JournalEntry.exists?(reference: "reversal:#{entry.id}")
  end

  test "KYC tier change: stale requests do not apply; rejection does nothing" do
    cust = user("Kyc Customer", tier: 1)
    req = MakerChecker.request!(action: "kyc_tier_change", params: { email: cust.email_address, to_tier: 2 }, reason: "documents verified in branch", by: @maker)
    cust.update!(kyc_tier: 0)
    assert_equal "failed", MakerChecker.approve!(req.id, by: @checker).status
    assert_equal 0, cust.reload.kyc_tier

    req2 = MakerChecker.request!(action: "kyc_tier_change", params: { email: cust.email_address, to_tier: 2 }, reason: "documents verified in branch", by: @maker)
    MakerChecker.reject!(req2.id, by: @checker, note: "not enough evidence")
    assert_equal "rejected", req2.reload.status
    assert_equal 0, cust.reload.kyc_tier
    assert_raises(MakerChecker::Denied) { MakerChecker.approve!(req2.id, by: @checker) }

    req3 = MakerChecker.request!(action: "kyc_tier_change", params: { email: cust.email_address, to_tier: 2 }, reason: "documents verified in branch", by: @maker)
    assert_equal "executed", MakerChecker.approve!(req3.id, by: @checker).status
    assert_equal 2, cust.reload.kyc_tier
  end

  test "settlement re-run pays a failed batch again, atomically, with four eyes" do
    m = merchant
    Ledger.post!(kind: "payment", mode: "live", reference: "seed-pay:#{SecureRandom.hex(4)}",
                 lines: [Ledger.debit(Account.system!("bank:trust", "live"), 2_000_00), Ledger.credit(m.pending_account("live"), 2_000_00)])
    batch = SettlementService.run!(mode: "live").find { _1.merchant_id == m.id }
    batch.bank_transfer.update_columns(external_ref: "BNK-MC1")
    BankingService.apply_bank_status!(external_ref: "BNK-MC1", status: "failed", reason: "account_closed")
    assert_equal "failed", batch.reload.status
    assert_equal 2_000_00, m.pending_account("live").current_balance_minor

    req = MakerChecker.request!(action: "settlement_rerun", params: { batch_id: batch.id }, reason: "merchant fixed their IBAN", by: @maker)
    done = MakerChecker.approve!(req.id, by: @checker)
    assert_equal "executed", done.status, done.result.inspect
    assert_equal "paying", batch.reload.status
    refute_equal done.result["previous_bank_transfer_id"], batch.bank_transfer_id
    assert_equal 0, m.pending_account("live").current_balance_minor
  end

  test "non-ops users cannot request; requests expire" do
    assert_raises(MakerChecker::Denied) { MakerChecker.request!(action: "settlement_rerun", params: { mode: "test" }, reason: "please run it now", by: user) }
    req = MakerChecker.request!(action: "settlement_rerun", params: { mode: "test" }, reason: "end of day catch-up", by: @maker)
    travel 25.hours do
      assert_raises(MakerChecker::Denied) { MakerChecker.approve!(req.id, by: @checker) }
      assert_equal "expired", req.reload.status
    end
  end
end
