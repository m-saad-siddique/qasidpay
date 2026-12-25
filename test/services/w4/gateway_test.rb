require "test_helper"

# W4 gateway: payment links, auth & capture, disputes, connect, subscriptions,
# invoices, payouts + reserves. Each money test ends with the verifier green.
class W4GatewayTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  def verifier_ok!(mode = "live")
    r = LedgerVerifier.call(mode:)
    w4 = r.checks.slice(:trial_balance, :trial_balance_per_currency, :balances, :safeguarding, :safeguarding_fx, :auth_holds, :dispute_holds, :w4_records_linked, :no_ghost_records)
    assert w4.values.all?, "verifier: #{w4} #{r.problems.first(5)}"
  end

  def paid_intent(m, c, amount, mode: "live", **opts)
    pi, = PaymentsService.create!(merchant: m, mode:, amount_minor: amount, **opts)
    PaymentsService.confirm!(intent: pi, customer: c)
    pi.reload
  end

  # ---------------- payment links ----------------
  test "single-use link: second payment is refused, uses counted only on success" do
    m, a, b = merchant, user, user
    fund(a, 5_000_00); fund(b, 5_000_00)
    link = m.payment_links.create!(mode: "live", description: "Stitching", amount_minor: 1_500_00, max_uses: 1)
    pi1, = PaymentsService.create!(merchant: m, mode: "live", amount_minor: 1_500_00, payment_link: link)
    pi2, = PaymentsService.create!(merchant: m, mode: "live", amount_minor: 1_500_00, payment_link: link)
    PaymentsService.confirm!(intent: pi1, customer: a)
    assert_equal "completed", link.reload.status
    err = assert_raises(PaymentsService::Error) { PaymentsService.confirm!(intent: pi2, customer: b) }
    assert_equal "link_unavailable", err.code
    assert_equal 5_000_00, b.wallet.reload.balance_minor
    assert_equal 1, link.reload.uses_count
  end

  test "an expired link is not usable and says so" do
    link = merchant.payment_links.create!(mode: "live", description: "x", expires_at: 1.minute.ago)
    refute link.usable?
    assert_equal "expired", link.as_api_json[:status]
  end

  # ---------------- auth & capture ----------------
  test "manual capture: authorize holds, partial capture pays merchant + returns the rest" do
    m, c = merchant(fee_bps: 200), user
    fund(c, 3_000_00)
    pi = paid_intent(m, c, 2_000_00, capture_method: "manual")
    assert_equal "requires_capture", pi.status
    assert_equal 1_000_00, c.wallet.reload.balance_minor
    assert_equal 2_000_00, Books.auth_holds("live").balance_minor
    verifier_ok!
    PaymentsService.capture!(intent: pi, amount_minor: 1_500_00)
    pi.reload
    assert_equal ["succeeded", 1_500_00, 30_00, 0], [pi.status, pi.amount_minor, pi.fee_minor, pi.amount_capturable_minor]
    assert_equal 1_500_00, c.wallet.reload.balance_minor
    assert_equal 1_470_00, m.pending_account("live").current_balance_minor
    assert_equal 0, Books.auth_holds("live").reload.balance_minor
    assert_equal pi, PaymentsService.capture!(intent: pi)   # idempotent
    verifier_ok!
  end

  test "void and automatic expiry release the hold" do
    m, c = merchant, user
    fund(c, 3_000_00)
    pi1 = paid_intent(m, c, 1_000_00, capture_method: "manual")
    pi2 = paid_intent(m, c, 1_000_00, capture_method: "manual")
    PaymentsService.cancel!(intent: pi1)
    pi2.update_columns(capture_before: 1.minute.ago)
    assert_equal 1, PaymentsService.expire_uncaptured!
    assert_equal %w[canceled canceled], [pi1.reload.status, pi2.reload.status]
    assert_equal "expired", pi2.metadata["cancellation_reason"]
    assert_equal 3_000_00, c.wallet.reload.balance_minor
    verifier_ok!
  end

  # ---------------- disputes ----------------
  test "dispute: funds held from merchant, refund blocked, lost -> customer refunded + fee" do
    m, c = merchant(fee_bps: 0), user
    fund(c, 2_000_00)
    pi = paid_intent(m, c, 1_000_00)
    fund_merchant = Ledger.post!(kind: "adj", mode: "live", reference: "mf:#{pi.id}",   # merchant has other sales to cover the fee
      lines: [Ledger.debit(Account.system!("bank:trust", "live"), 1_000_00), Ledger.credit(m.pending_account("live"), 1_000_00)])
    assert fund_merchant
    d = DisputesService.open!(intent: pi, reason: "product_not_received")
    assert_equal 1_000_00, Books.dispute_holds("live").balance_minor
    err = assert_raises(PaymentsService::Error) { PaymentsService.refund!(intent: pi.reload) }
    assert_equal "charge_disputed", err.code
    assert_raises(DisputesService::Error) { DisputesService.open!(intent: pi.reload, reason: "general") }   # one open dispute
    verifier_ok!
    DisputesService.resolve!(dispute: d, outcome: "lost")
    assert_equal "lost", d.reload.status
    assert_equal 2_000_00, c.wallet.reload.balance_minor
    assert_equal 1_000_00 - Dispute::FEE, m.pending_account("live").current_balance_minor
    assert_equal "refunded", pi.reload.status
    verifier_ok!
  end

  test "dispute won in the sandbox with winning_evidence reinstates the funds" do
    m, c = merchant(fee_bps: 0), user
    fund(c, 2_000_00, mode: "test")
    pi = paid_intent(m, c, 800_00, mode: "test")
    d = DisputesService.open!(intent: pi, reason: "fraudulent")
    DisputesService.submit_evidence!(dispute: d, evidence: { "product_description" => "winning_evidence: signed delivery" })
    assert_equal "won", d.reload.status
    assert_equal 800_00, m.pending_account("test").current_balance_minor
    verifier_ok!("test")
  end

  test "missed evidence deadline = lost" do
    m, c = merchant(fee_bps: 0), user
    fund(c, 2_000_00)
    pi = paid_intent(m, c, 1_000_00)
    d = DisputesService.open!(intent: pi, reason: "general")
    d.update_columns(evidence_due_by: 1.minute.ago)
    assert_equal 1, DisputesService.expire_overdue!
    assert_equal "lost", d.reload.status
  end

  # ---------------- connect ----------------
  test "destination charge: platform keeps fee + application fee, seller gets the rest; refund reverses pro rata" do
    platform, c = merchant(fee_bps: 300), user
    fund(c, 5_000_00)
    seller = ConnectService.create_account!(platform:, name: "Seller", mode: "live")
    pi = paid_intent(platform, c, 2_000_00, destination: seller, application_fee_minor: 100_00)
    # 2,000 - 60 processing - 100 app fee = 1,840 to the seller
    assert_equal 1_840_00, seller.pending_account("live").current_balance_minor
    assert_equal 100_00, platform.pending_account("live").current_balance_minor
    PaymentsService.refund!(intent: pi, amount_minor: 1_000_00)
    assert_equal 920_00, seller.pending_account("live").current_balance_minor
    assert_equal 920_00, pi.connect_transfer.reload.reversed_minor
    verifier_ok!
  end

  test "a platform can only route to its own connected accounts" do
    p1, p2 = merchant, merchant
    other = ConnectService.create_account!(platform: p2, name: "Not yours", mode: "live")
    err = assert_raises(PaymentsService::Error) { PaymentsService.create!(merchant: p1, mode: "live", amount_minor: 1_000_00, destination: other) }
    assert_equal "parameter_invalid", err.code
  end

  # ---------------- subscriptions + test clocks + dunning ----------------
  test "test clock: renewals bill each period once; failures go past_due -> retries -> unpaid" do
    m, c = merchant(fee_bps: 0), user
    fund(c, 1_500_00, mode: "test")
    plan = m.plans.create!(mode: "test", name: "Gym", amount_minor: 1_000_00, interval: "month")
    clock = m.test_clocks.create!(name: "t", frozen_time: Time.current)
    mandate = SubscriptionsService.consent!(user: c, merchant: m, mode: "test", max_amount_minor: plan.amount_minor)
    sub = SubscriptionsService.subscribe!(plan:, user: c, mandate:, test_clock: clock)
    assert_equal ["active", 500_00], [sub.status, c.wallet("test").reload.balance_minor]
    SubscriptionsService.advance_clock!(clock, to: clock.frozen_time + 32.days)    # renewal fails: only Rs 500 left
    assert_equal ["past_due", 1], [sub.reload.status, sub.failed_attempts]
    SubscriptionsService.advance_clock!(clock, to: clock.reload.frozen_time + 2.days)
    assert_equal 2, sub.reload.failed_attempts
    fund(c, 1_000_00, mode: "test")
    SubscriptionsService.advance_clock!(clock, to: clock.reload.frozen_time + 4.days)
    assert_equal ["active", 0], [sub.reload.status, sub.failed_attempts]
    assert_equal 2, sub.invoices.where(status: "paid").count
    assert_equal 1, sub.invoices.where(period_start: sub.invoices.order(:id).last.period_start).count
    verifier_ok!("test")
  end

  test "revoked mandate stops charges" do
    m, c = merchant, user
    fund(c, 5_000_00)
    plan = m.plans.create!(mode: "live", name: "News", amount_minor: 300_00)
    mandate = SubscriptionsService.consent!(user: c, merchant: m, mode: "live", max_amount_minor: 300_00)
    sub = SubscriptionsService.subscribe!(plan:, user: c, mandate:)
    mandate.revoke!
    sub.update_columns(current_period_end: 1.minute.ago)
    SubscriptionsService.process!(sub.reload)
    assert_equal "past_due", sub.reload.status
    assert_equal 5_000_00 - 300_00, c.wallet.reload.balance_minor
  end

  # ---------------- invoices ----------------
  test "invoice paid through its hosted intent is marked paid atomically" do
    m, c = merchant, user
    fund(c, 5_000_00)
    inv = InvoicesService.create!(merchant: m, mode: "live", items: [{ "description" => "Design", "amount" => 2_000_00 }], due_date: Date.current + 7, customer_handle: c.email_address)
    pi, = InvoicesService.intent_for!(inv)
    PaymentsService.confirm!(intent: pi, customer: c)
    assert_equal "paid", inv.reload.status
    assert_raises(InvoicesService::Error) { InvoicesService.intent_for!(inv) }
  end

  # ---------------- payouts + reserve + schedule ----------------
  test "instant payout charges the fee; reserve is held back first" do
    m, c = merchant(fee_bps: 0), user
    m.update!(reserve_bps: 1_000, reserve_days: 30, settlement_iban: "PK36SCBL0000001123456702")
    fund(c, 20_000_00)
    paid_intent(m, c, 10_000_00)
    ReserveService.rebalance!(merchant: m, mode: "live")
    assert_equal 1_000_00, m.reserve_account("live").reload.balance_minor
    assert_equal 9_000_00, PayoutsService.available_minor(m, "live")
    err = assert_raises(PayoutsService::Error) { PayoutsService.create!(merchant: m, mode: "live", amount_minor: 9_500_00) }
    assert_match "too low", err.message
    bt = PayoutsService.create!(merchant: m, mode: "live", amount_minor: 5_000_00, method: "instant")
    assert_equal 50_00, bt.fee_minor
    assert_equal 9_000_00 - 5_000_00 - 50_00, PayoutsService.available_minor(m, "live")
    verifier_ok!
  end

  test "weekly schedule pays only on the payout weekday; manual never" do
    m = merchant
    m.update!(payout_schedule: "weekly", payout_weekday: 3)
    assert PayoutsService.due_today?(m, Date.new(2026, 12, 23))   # a Wednesday
    refute PayoutsService.due_today?(m, Date.new(2026, 12, 24))
    m.update!(payout_schedule: "manual")
    refute PayoutsService.due_today?(m, Date.new(2026, 12, 23))
  end
end
