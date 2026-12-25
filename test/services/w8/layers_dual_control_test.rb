require "test_helper"
require_relative "layers_helper"

# W8 layers 2: dual control on large money-out (DualControl) - hold, four eyes, release / reject /
# expire, anti-structuring, and the races (real threads, real commits).
class W8LayersDualControlTest < ActiveSupport::TestCase
  include W8LayersHelper
  IBAN = "PK36SCBL0000001123456702"
  LIMIT = 500_000_00

  setup do
    @alice = user.tap { fund(_1, 1_200_000_00) }
    @ops1, @ops2, @ops3 = ops_user, ops_user, ops_user
  end

  test "a withdrawal at the limit is reserved and held, never sent; the requester cannot approve; a second ops user releases it" do
    before = @alice.wallet.reload.balance_minor
    bt = BankingService.request_withdrawal!(user: @alice, amount_minor: LIMIT, iban: IBAN)
    assert_equal "awaiting_approval", bt.status
    assert_equal before - LIMIT, @alice.wallet.reload.balance_minor, "money reserved like any payout"
    a = OpsApproval.find_by!(action: "large_payout")
    assert_equal @alice.id, a.requested_by_id
    assert_equal bt.id, a.params["bank_transfer_id"]
    # the bank job does not send a held transfer
    assert_raises(DualControl::Held) { BankPayoutJob.new.perform(bt.id, IBAN) }
    # a customer (or anyone not ops) cannot approve; an ops user who is the payee cannot either
    assert_raises(MakerChecker::Denied) { MakerChecker.approve!(a.id, by: @alice) }
    @alice.update!(role: "ops")
    assert_raises(MakerChecker::Denied) { MakerChecker.approve!(a.id, by: @alice) }
    @alice.update!(role: "customer")
    # releasing around the approval: refused by the database
    assert_raises(ActiveRecord::StatementInvalid) { BankTransfer.where(id: bt.id).update_all(status: "pending") }
    assert_raises(ActiveRecord::StatementInvalid) { BankTransfer.where(id: bt.id).update_all(status: "completed") }
    assert_raises(ActiveRecord::StatementInvalid) { BankTransfer.where(id: bt.id).update_all(external_ref: "bank_x") }
    assert_raises(ArgumentError) { MakerChecker.request!(action: "large_payout", params: { bank_transfer_id: bt.id }, reason: "please release this one", by: @ops1) }
    done = MakerChecker.approve!(a.id, by: @ops2)
    assert_equal "executed", done.status, done.result.inspect
    assert_equal "pending", bt.reload.status
    assert_equal 1, ActiveRecord::Base.connection.select_value("SELECT count(*) FROM ops_approvals WHERE action = 'large_payout'")
  end

  test "a rejected or expired hold returns the money with a new entry" do
    bt = BankingService.request_withdrawal!(user: @alice, amount_minor: 600_000_00, iban: IBAN)
    a = OpsApproval.find_by!(action: "large_payout")
    MakerChecker.reject!(a.id, by: @ops1, note: "customer did not confirm")
    assert_equal "failed", bt.reload.status
    assert JournalEntry.exists?(reference: "bank:#{bt.public_id}:reverse")
    assert_equal 1_200_000_00, @alice.wallet.reload.balance_minor

    bt2 = BankingService.request_withdrawal!(user: @alice, amount_minor: 600_000_00, iban: IBAN)
    a2 = OpsApproval.find_by!(action: "large_payout", status: "pending")
    OpsApproval.where(id: a2.id).update_all(expires_at: 1.minute.ago)
    assert_equal 1, DualControl.expire_due!
    assert_equal "failed", bt2.reload.status
    assert_equal "expired", a2.reload.status
    assert_equal 1_200_000_00, @alice.wallet.reload.balance_minor
    assert LedgerVerifier.call(mode: "live").checks[:trial_balance]
  end

  test "anti-structuring: small withdrawals adding up above the limit in 24 h are held too" do
    4.times { assert_equal "pending", BankingService.request_withdrawal!(user: @alice, amount_minor: 120_000_00, iban: IBAN).status }
    assert_equal "awaiting_approval", BankingService.request_withdrawal!(user: @alice, amount_minor: 120_000_00, iban: IBAN).status
    assert_equal "pending", BankingService.request_withdrawal!(user: user.tap { fund(_1, 100_00) }, amount_minor: 100_00, iban: IBAN).status, "per owner"
  end

  test "a large merchant payout is held for the owner's approval chain; an instant fee is returned on rejection" do
    m = merchant(fee_bps: 0)
    payer = user.tap { fund(_1, 700_000_00) }
    2.times do
      pi, = PaymentsService.create!(merchant: m, mode: "live", amount_minor: 300_000_00)
      PaymentsService.confirm!(intent: pi, customer: payer)
    end
    bt = PayoutsService.create!(merchant: m, mode: "live", amount_minor: 550_000_00, method: "instant")
    assert_equal "awaiting_approval", bt.status
    a = OpsApproval.find_by!(action: "large_payout")
    assert_equal m.user_id, a.requested_by_id
    MakerChecker.reject!(a.id, by: @ops1, note: "not expected")
    assert_equal 600_000_00, m.pending_account("live").current_balance_minor, "payout + instant fee both returned"
  end

  # ---- races ----
  test "race: 10 parallel Rs 100,000 withdrawals -> exactly 5 go out directly, 5 are held" do
    res = in_threads(10) { BankingService.request_withdrawal!(user: User.find(@alice.id), amount_minor: 100_000_00, iban: IBAN).status }
    assert_equal({ "awaiting_approval" => 5, "pending" => 5 }, res.tally.sort.to_h)
    assert_equal 5, OpsApproval.where(action: "large_payout").count
  end

  test "race: two checkers approve the same hold at once -> released exactly once" do
    bt = BankingService.request_withdrawal!(user: @alice, amount_minor: LIMIT, iban: IBAN)
    a = OpsApproval.find_by!(action: "large_payout")
    res = in_threads(2) do |i|
      MakerChecker.approve!(a.id, by: [@ops2, @ops3][i]).status
    rescue MakerChecker::Denied => e
      e.message[/already/] ? :denied : e.message
    end
    assert_equal ["executed", :denied].sort_by(&:to_s), res.sort_by(&:to_s)
    assert_equal "pending", bt.reload.status
  end

  test "race: approve vs reject at once -> one wins, the money is either sent or returned, never both" do
    bt = BankingService.request_withdrawal!(user: @alice, amount_minor: LIMIT, iban: IBAN)
    a = OpsApproval.find_by!(action: "large_payout")
    in_threads(2) do |i|
      i.zero? ? MakerChecker.approve!(a.id, by: @ops2) : MakerChecker.reject!(a.id, by: @ops3, note: "race")
    rescue MakerChecker::Denied
      :denied
    end
    bt.reload
    reversed = JournalEntry.exists?(reference: "bank:#{bt.public_id}:reverse")
    if a.reload.status == "executed"
      assert_equal "pending", bt.status
      refute reversed
    else
      assert_equal "failed", bt.status
      assert reversed
    end
    assert_equal 1_200_000_00 - (reversed ? 0 : LIMIT), @alice.wallet.reload.balance_minor
  end
end
