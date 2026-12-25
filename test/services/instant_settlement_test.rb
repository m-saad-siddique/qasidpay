require "test_helper"

# Instant settlement in the LEDGER (the chain receipt is only queued here; the
# relayer test covers the chain side). Every test ends with the verifier's
# money checks green: balanced, cached == computed, safeguarded.
class InstantSettlementTest < ActiveSupport::TestCase
  def instant_merchant(fee_bps: 250)
    merchant(fee_bps:).tap { |m| m.update!(settlement_speed: "instant") }
  end

  def pay(m, c, amount, mode: "live")
    pi, _ = PaymentsService.create!(merchant: m, mode:, amount_minor: amount)
    PaymentsService.confirm!(intent: pi, customer: c)
    pi.reload
  end

  def assert_books_green(mode = "live")
    r = LedgerVerifier.call(mode:)
    %i[trial_balance balances safeguarding no_ghost_records instant_settlement].each do |k|
      assert r.checks[k], "#{k} failed: #{r.problems.inspect}"
    end
  end

  test "instant merchant: payment is settled at once (net of fee), receipt queued, exactly once" do
    m, c = instant_merchant, user
    fund(c, 5_000_00)
    pi = pay(m, c, 1_000_00)
    assert_equal "due", pi.settlement_state

    assert_equal 1, InstantSettlementService.settle_due!
    assert_equal 0, InstantSettlementService.settle_due!, "second run is a no-op"
    refute InstantSettlementService.settle!(pi.reload)

    pi.reload
    assert_equal "settled", pi.settlement_state
    assert_equal "settle:instant:#{pi.public_id}", pi.settlement_entry.reference
    assert_equal 0, m.pending_account("live").current_balance_minor
    assert_equal 975_00, m.settled_account("live").reload.balance_minor
    assert_equal 25_00, Account.system!("revenue:fees", "live").current_balance_minor

    leg = Chain::Settlement.find_by!(reference: pi.settlement_entry.reference)
    assert_equal ["instant", 975_00, "queued", Chain.ref_hash("live", leg.reference)], [leg.kind, leg.amount_minor, leg.status, leg.ref_hash]
    assert_equal pi.succeeded_at.to_i, leg.origin_at.to_i
    assert_equal "0x#{pi.settlement_entry.entry_hash}", leg.leg["entryHash"]
    assert Event.exists?(event_type: "payment_intent.settled", merchant: m)
    assert_books_green
  end

  test "daily merchant keeps the old flow: pending until the batch" do
    m, c = merchant, user
    fund(c, 2_000_00)
    pi = pay(m, c, 1_000_00)
    assert_nil pi.settlement_state
    assert_equal 0, InstantSettlementService.settle_due!
    assert_equal 975_00, m.pending_account("live").current_balance_minor
    assert_books_green
  end

  test "refund after instant settlement debits the settled balance and queues a refund receipt" do
    m, c = instant_merchant, user
    fund(c, 5_000_00)
    pi = pay(m, c, 1_000_00)
    InstantSettlementService.settle_due!
    refund = PaymentsService.refund!(intent: pi.reload, amount_minor: 400_00)
    assert_equal 575_00, m.settled_account("live").reload.balance_minor
    assert_equal 4_400_00, c.wallet.reload.balance_minor
    leg = Chain::Settlement.find_by!(reference: "refund:#{refund.public_id}")
    assert_equal ["refund", 400_00], [leg.kind, leg.amount_minor]
    assert_books_green
  end

  test "refund while settlement is still due settles first, then refunds" do
    m, c = instant_merchant, user
    fund(c, 5_000_00)
    pi = pay(m, c, 1_000_00)
    PaymentsService.refund!(intent: pi, amount_minor: 1_000_00)
    pi.reload
    assert_equal ["settled", "refunded"], [pi.settlement_state, pi.status]
    # settled 975 then refunded 1000 -> 25 shortfall advanced (the fee is kept by us)
    assert_equal 0, m.settled_account("live").reload.balance_minor
    assert_equal 25_00, m.receivable_account("live").reload.balance_minor
    assert_equal 5_000_00, c.wallet.reload.balance_minor
    assert_books_green
  end

  test "refund after the money was paid out creates a receivable; the next settlement recovers it" do
    m, c = instant_merchant, user
    fund(c, 10_000_00)
    pi = pay(m, c, 2_000_00)
    InstantSettlementService.settle_due!
    SettlementService.run!(mode: "live")   # sweeps settled -> bank payout
    assert_equal 0, m.settled_account("live").reload.balance_minor
    assert_equal 1, Chain::Settlement.where(kind: "batch", merchant: m).count

    trust_before = Account.system!("bank:trust", "live").reload.balance_minor
    PaymentsService.refund!(intent: pi.reload, amount_minor: 500_00)
    assert_equal 500_00, m.receivable_account("live").reload.balance_minor
    assert_equal trust_before + 500_00, Account.system!("bank:trust", "live").reload.balance_minor, "company capital funds the refund"
    assert_books_green

    pi2 = pay(m, c, 1_000_00)   # net 975
    InstantSettlementService.settle_due!
    assert_equal 0, m.receivable_account("live").reload.balance_minor
    assert_equal 475_00, m.settled_account("live").reload.balance_minor
    assert_equal 500_00, pi2.reload.settlement_entry.metadata["recovered"]
    assert_equal trust_before, Account.system!("bank:trust", "live").reload.balance_minor, "advance returned to capital"
    assert_books_green
  end

  test "daily merchant: refund beyond pending is advanced and recovered by the next daily batch" do
    m, c = merchant, user
    fund(c, 10_000_00)
    pi = pay(m, c, 1_000_00)
    SettlementService.run!(mode: "live", business_date: Date.current - 1)
    PaymentsService.refund!(intent: pi.reload, amount_minor: 300_00)
    assert_equal 300_00, m.receivable_account("live").reload.balance_minor
    pay(m, c, 2_000_00)   # pending 1950
    SettlementService.run!(mode: "live")
    assert_equal 0, m.receivable_account("live").reload.balance_minor
    batch = m.settlement_batches.find_by!(business_date: Date.current)
    assert_equal 1_650_00, batch.net_minor
    assert_books_green
  end

  test "sandbox book settles separately" do
    m, c = instant_merchant, user
    fund(c, 1_000_00, mode: "test")
    pi = pay(m, c, 500_00, mode: "test")
    InstantSettlementService.settle_due!
    assert_equal 487_50, m.settled_account("test").reload.balance_minor
    assert_equal "test", Chain::Settlement.find_by!(payment_intent: pi).mode
    assert_books_green("test")
  end
end
