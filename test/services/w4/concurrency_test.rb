require "test_helper"

# W4 races with real threads and real commits: the database guards must hold.
class W4ConcurrencyTest < ActiveSupport::TestCase
  self.use_transactional_tests = false

  teardown do
    conn = ActiveRecord::Base.connection
    %w[postings journal_entries ledger_blocks balance_checkpoints audit_logs].each { |t| conn.execute("ALTER TABLE #{t} DISABLE TRIGGER USER") }
    conn.execute(<<~SQL)
      TRUNCATE postings, journal_entries, ledger_blocks, balance_checkpoints, transfers, idempotency_keys, risk_alerts, risk_cases, card_challenges,
        card_authorizations, cards, connect_transfers, disputes, refunds, invoices, subscriptions, mandates, plans, test_clocks, payment_intents,
        payment_links, events, notifications, audit_logs, accounts, merchants, devices, sessions, users RESTART IDENTITY CASCADE
    SQL
    %w[postings journal_entries ledger_blocks balance_checkpoints audit_logs].each { |t| conn.execute("ALTER TABLE #{t} ENABLE TRIGGER USER") }
  end

  def in_threads(n)
    gate = Concurrent::CountDownLatch.new(1)
    threads = n.times.map { |i| Thread.new { ActiveRecord::Base.connection_pool.with_connection { gate.wait; yield i } } }
    gate.count_down
    threads.map(&:value)
  end

  test "10 buyers race for a single-use link: exactly one pays" do
    m = merchant
    link = m.payment_links.create!(mode: "live", description: "Last one", amount_minor: 1_000_00, max_uses: 1)
    buyers = 10.times.map { user.tap { fund(_1, 2_000_00) } }
    intents = buyers.map { PaymentsService.create!(merchant: m, mode: "live", amount_minor: 1_000_00, payment_link: link).first }
    results = in_threads(10) do |i|
      PaymentsService.confirm!(intent: PaymentIntent.find(intents[i].id), customer: buyers[i]) && :paid
    rescue PaymentsService::Error
      :refused
    end
    assert_equal 1, results.count(:paid)
    assert_equal 1, link.reload.uses_count
    assert_equal 1, PaymentIntent.where(payment_link: link, status: "succeeded").count
  end

  test "two parallel disputes on one payment: one opens, funds held once" do
    m, c = merchant(fee_bps: 0), user
    fund(c, 2_000_00)
    pi, = PaymentsService.create!(merchant: m, mode: "live", amount_minor: 1_000_00)
    PaymentsService.confirm!(intent: pi, customer: c)
    results = in_threads(6) do
      DisputesService.open!(intent: PaymentIntent.find(pi.id), reason: "general") && :opened
    rescue DisputesService::Error, ActiveRecord::RecordNotUnique
      :refused
    end
    assert_equal 1, results.count(:opened)
    assert_equal 1_000_00, Books.dispute_holds("live").balance_minor
  end

  test "parallel billing workers bill a subscription period once" do
    m, c = merchant(fee_bps: 0), user
    fund(c, 10_000_00)
    plan = m.plans.create!(mode: "live", name: "Box", amount_minor: 1_000_00)
    mandate = SubscriptionsService.consent!(user: c, merchant: m, mode: "live", max_amount_minor: 1_000_00)
    sub = SubscriptionsService.subscribe!(plan:, user: c, mandate:)
    sub.update_columns(current_period_end: 1.minute.ago)
    in_threads(8) { SubscriptionsService.process!(Subscription.find(sub.id)) }
    assert_equal 2, sub.invoices.count
    assert_equal 10_000_00 - 2_000_00, c.wallet.reload.balance_minor
  end

  test "card daily limit holds under parallel authorizations" do
    u = user
    fund(u, 100_000_00)
    card = Card.issue!(u, "live", daily_limit_minor: 5_000_00)
    results = in_threads(10) do
      CardsService.authorize!(card: Card.find(card.id), amount_minor: 1_000_00, merchant_name: "Shop") && :ok
    rescue CardsService::Declined
      :declined
    end
    assert_equal 5, results.count(:ok)
    assert_equal 5_000_00, Account.system!("card:holds", "live").balance_minor
  end

  test "an FX quote executes once under parallel clicks" do
    u = user
    fund(u, 100_000_00)
    q = FxService.quote!(user: u, mode: "live", sell_currency: "PKR", buy_currency: "AED", sell_minor: 10_000_00)
    in_threads(6) { FxService.execute!(quote: FxQuote.find(q.id), user: u) }
    assert_equal 1, JournalEntry.where(reference: "fx:#{q.public_id}").count
    assert_equal 90_000_00, u.wallet.reload.balance_minor
  end
end
