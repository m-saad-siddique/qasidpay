require "test_helper"

# W8 appsec / authz (bin/redteam authz, docs/upgrade/W8-parts/appsec.md).
# az-mc-02: four eyes were two ops accounts, not two INDEPENDENT people - an ops user could
# approve a colleague's ledger reversal that puts money back into the approver's OWN wallet
# (or their own merchant). The red-team run executed such a reversal before the fix.
class W8AppsecAuthzTest < ActiveSupport::TestCase
  setup do
    @maker = user("Maker Ops").tap { _1.update!(role: "ops") }
    @checker = user("Checker Ops").tap { _1.update!(role: "ops") }
  end

  def sent_by(sender, amount = 100_00)
    fund(sender, 1_000_00)
    TransfersService.send_money!(sender:, recipient_handle: user.email_address, amount_minor: amount, mode: "live").journal_entry
  end

  test "az-mc-02: the checker cannot approve a reversal that pays their own wallet back" do
    entry = sent_by(@checker)
    req = MakerChecker.request!(action: "ledger_reversal", params: { journal_entry_id: entry.id }, reason: "sent to the wrong wallet", by: @maker)
    err = assert_raises(MakerChecker::Denied) { MakerChecker.approve!(req.id, by: @checker) }
    assert_match(/your own account/, err.message)
    assert_equal "pending", req.reload.status
    assert_equal 900_00, @checker.wallet.reload.balance_minor
    refute JournalEntry.exists?(reference: "reversal:#{entry.id}")
  end

  test "az-mc-02: ...nor one that touches a merchant the checker owns" do
    shop = Merchant.create!(user: @checker, name: "Checker's shop", fee_bps: 0)
    payer = user
    fund(payer, 1_000_00)
    pi, = PaymentsService.create!(merchant: shop, mode: "live", amount_minor: 500_00, description: "x")
    PaymentsService.confirm!(intent: pi, customer: payer)
    entry = JournalEntry.where(id: Posting.where(account_id: Account.where(merchant_id: shop.id)).select(:journal_entry_id)).order(:id).last
    req = MakerChecker.request!(action: "ledger_reversal", params: { journal_entry_id: entry.id }, reason: "chargeback by hand", by: @maker)
    assert_raises(MakerChecker::Denied) { MakerChecker.approve!(req.id, by: @checker) }
    assert_equal "pending", req.reload.status
  end

  test "an independent third ops user can still approve it" do
    entry = sent_by(@checker)
    req = MakerChecker.request!(action: "ledger_reversal", params: { journal_entry_id: entry.id }, reason: "sent to the wrong wallet", by: @maker)
    third = user("Third Ops").tap { _1.update!(role: "ops") }
    assert_equal "executed", MakerChecker.approve!(req.id, by: third).status
    assert_equal 1_000_00, @checker.wallet.reload.balance_minor
  end
end
