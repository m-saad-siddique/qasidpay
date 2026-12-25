require "test_helper"

# W8 money red team: the FAILs found by redteam/suites/money.rb, as real-thread regressions.
class W8MoneyRacesTest < ActiveSupport::TestCase
  self.use_transactional_tests = false

  teardown do
    conn = ActiveRecord::Base.connection
    %w[postings journal_entries ledger_blocks balance_checkpoints audit_logs].each { |t| conn.execute("ALTER TABLE #{t} DISABLE TRIGGER USER") }
    conn.execute(<<~SQL)
      TRUNCATE postings, journal_entries, ledger_blocks, balance_checkpoints, transfers, idempotency_keys, risk_alerts, risk_cases,
        card_authorizations, cards, refunds, disputes, payment_intents, chain_settlements, bank_transfers, pots, events, notifications,
        audit_logs, accounts, merchants, devices, sessions, users RESTART IDENTITY CASCADE
    SQL
    %w[postings journal_entries ledger_blocks balance_checkpoints audit_logs].each { |t| conn.execute("ALTER TABLE #{t} ENABLE TRIGGER USER") }
  end

  def in_threads(n)
    gate = Concurrent::CountDownLatch.new(1)
    threads = n.times.map { |i| Thread.new { ActiveRecord::Base.connection_pool.with_connection { gate.wait; yield i } } }
    gate.count_down
    threads.map(&:value)
  end

  # redteam lim-01: the velocity rule counted transfers OUTSIDE the wallet lock.
  test "velocity rule holds under parallel transfers: exactly VELOCITY_MAX per minute" do
    a, b = user, user
    fund(a, 1_000_00)
    n = RiskEngine::VELOCITY_MAX + 6
    res = in_threads(n) do
      TransfersService.send_money!(sender: User.find(a.id), recipient_handle: b.email_address, amount_minor: 1_00) && :sent
    rescue TransfersService::Rejected => e
      e.code
    end
    assert_equal RiskEngine::VELOCITY_MAX, res.count(:sent), res.tally.inspect
    assert_equal ["risk_velocity"], (res - [:sent]).uniq
    assert_equal RiskEngine::VELOCITY_MAX, Transfer.where(sender: a).count
    assert_operator RiskAlert.where(user: a, rule: "velocity").count, :>=, 1, "the block is still recorded (alert committed)"
    assert_equal 1_000_00 - RiskEngine::VELOCITY_MAX * 1_00, a.wallet.reload.balance_minor
  end

  # redteam ds-06b: deposit checked a stale "active" status and landed in a just-closed pot.
  test "a pot being closed never keeps money from parallel deposits" do
    u = user
    fund(u, 1_000_00)
    10.times do
      pot = PotsService.create!(user: u, mode: "live", name: "race #{SecureRandom.hex(2)}")
      PotsService.deposit!(pot:, amount_minor: 10_00)
      in_threads(8) do |i|
        p = Pot.find(pot.id)
        i.zero? ? PotsService.close!(pot: p) : PotsService.deposit!(pot: p, amount_minor: 1_00)
      rescue PotsService::Error
        :refused
      rescue ActiveRecord::LockWaitTimeout
        :busy   # a loaded CI box: the waiter gave up, nothing committed
      end
      PotsService.close!(pot: Pot.find(pot.id)) unless pot.reload.status == "closed"
      pot.reload
      assert_equal "closed", pot.status
      assert_equal 0, pot.account.reload.balance_minor, "money stuck in a closed pot"
    end
    assert_equal 1_000_00, u.wallet.reload.balance_minor
  end

  # redteam mr-01: a merchant that cashed out could refund every past payment on our money.
  test "refund advances are capped per merchant, also under parallel refunds" do
    m = merchant(fee_bps: 0)
    payer = user
    limit = InstantSettlementService::REFUND_ADVANCE_LIMIT_MINOR
    fund(payer, limit * 2)
    pis = Array.new(15) do
      pi, = PaymentsService.create!(merchant: m, mode: "live", amount_minor: limit / 10)
      PaymentsService.confirm!(intent: pi, customer: payer)
    end
    # the merchant's pending balance (daily merchant) is paid out: nothing left to refund from
    PayoutsService.create!(merchant: m, mode: "live", amount_minor: m.pending_account("live").current_balance_minor)
    res = in_threads(15) do |i|
      PaymentsService.refund!(intent: PaymentIntent.find(pis[i].id)) && :refunded
    rescue PaymentsService::Error => e
      e.code
    end
    assert_equal 10, res.count(:refunded), res.tally.inspect
    assert_equal ["merchant_balance_insufficient"], (res - [:refunded]).uniq
    assert_equal limit, m.receivable_account("live").reload.balance_minor
    assert LedgerVerifier.call(mode: "live").ok
  end

  # redteam ds-09, proven here while the sandbox book is frozen (MoneyOutFreeze #1 needs two humans,
  # so the live suite SKIPs it): 20 parallel Rs 100 payouts from Rs 1,000 -> exactly 10 leave.
  test "parallel payouts never pay out more than the merchant has" do
    m = merchant(fee_bps: 0)
    payer = user
    fund(payer, 1_000_00)
    pi, = PaymentsService.create!(merchant: m, mode: "live", amount_minor: 1_000_00)
    PaymentsService.confirm!(intent: pi, customer: payer)
    res = in_threads(20) do
      PayoutsService.create!(merchant: Merchant.find(m.id), mode: "live", amount_minor: 100_00) && :paid
    rescue PayoutsService::Error
      :refused
    rescue ActiveRecord::LockWaitTimeout
      :busy
    end
    paid = res.count(:paid)
    assert_equal 10, paid, res.tally.inspect if res.count(:busy).zero?
    assert_operator paid, :<=, 10, res.tally.inspect
    assert_equal paid, BankTransfer.where(merchant: m).count
    assert_equal 1_000_00 - paid * 100_00, MerchantFunds.available_minor(m, "live")
    assert LedgerVerifier.call(mode: "live").ok
  end

  test "card hold: parallel capture and void produce exactly one final entry" do
    u = user
    fund(u, 1_000_00, mode: "test")
    card = Card.issue!(u, "test")
    auth = CardsService.authorize!(card:, amount_minor: 300_00, merchant_name: "Shop")
    res = in_threads(10) do |i|
      a = CardAuthorization.find(auth.id)
      i.even? ? CardsService.capture!(auth: a) : CardsService.void!(auth: a)
      :ok
    rescue ArgumentError
      :refused
    end
    assert_equal 1, JournalEntry.where(reference: "card:#{auth.public_id}:final").count
    final = auth.reload.status
    assert_includes %w[captured voided], final
    assert_equal final == "captured" ? 700_00 : 1_000_00, u.wallet("test").reload.balance_minor
    assert res.include?(:ok)
  end
  # redteam mr-01 (second run): 300 parallel refunds on ONE merchant queue on its settled/
  # receivable row locks; past the DB role's lock_timeout Postgres cancels the waiter. That
  # must roll back cleanly (no half refund) and surface as ActiveRecord::LockWaitTimeout,
  # which the API answers with a retryable 429 lock_timeout (see w8_money_api_test).
  test "refunds that time out waiting for the merchant's locks leave nothing behind" do
    m = merchant(fee_bps: 0)
    payer = user
    fund(payer, 100_000_00)
    pis = Array.new(24) do
      pi, = PaymentsService.create!(merchant: m, mode: "live", amount_minor: 100_00)
      PaymentsService.confirm!(intent: pi, customer: payer)
    end
    res = in_threads(24) do |i|
      ActiveRecord::Base.transaction do
        ActiveRecord::Base.connection.execute("SET LOCAL lock_timeout = '20ms'")
        ActiveRecord::Base.connection.execute("SELECT pg_sleep(0.05)") if i.zero?
        PaymentsService.refund!(intent: PaymentIntent.find(pis[i].id))
      end
      :refunded
    rescue ActiveRecord::LockWaitTimeout
      :timeout
    end
    refunded = Refund.where(payment_intent_id: pis.map(&:id)).count
    assert_equal res.count(:refunded), refunded, res.tally.inspect
    assert_equal refunded * 100_00, PaymentIntent.where(id: pis.map(&:id)).sum(:refunded_minor)
    assert_equal 0, PaymentIntent.where(id: pis.map(&:id), status: "succeeded").where("refunded_minor > 0").count
    assert_equal 100_000_00 - (24 - refunded) * 100_00, payer.wallet.reload.balance_minor
    assert LedgerVerifier.call(mode: "live").ok
  end
end
