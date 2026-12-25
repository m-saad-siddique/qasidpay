require "test_helper"

# Real threads, real connections, real commits (no transactional fixtures).
class ConcurrencyTest < ActiveSupport::TestCase
  self.use_transactional_tests = false

  teardown do
    conn = ActiveRecord::Base.connection
    %w[postings journal_entries ledger_blocks].each { |t| conn.execute("ALTER TABLE #{t} DISABLE TRIGGER USER") }
    conn.execute("TRUNCATE postings, journal_entries, ledger_blocks, transfers, idempotency_keys, risk_alerts, accounts, merchants, sessions, users RESTART IDENTITY CASCADE")
    %w[postings journal_entries ledger_blocks].each { |t| conn.execute("ALTER TABLE #{t} ENABLE TRIGGER USER") }
  end

  def in_threads(n)
    gate = Concurrent::CountDownLatch.new(1)
    threads = n.times.map { |i| Thread.new { ActiveRecord::Base.connection_pool.with_connection { gate.wait; yield i } } }
    gate.count_down
    threads.map(&:value)
  end

  test "double spend: 20 parallel transfers of Rs 100 from a Rs 500 wallet -> exactly 5 succeed" do
    a, b = user("Ali"), user("Bina")
    fund(a, 500_00)
    results = in_threads(20) do |i|
      Ledger.post!(kind: "transfer", mode: "live", reference: "race#{i}", lines: [Ledger.debit(a.wallet, 100_00), Ledger.credit(b.wallet, 100_00)])
      :ok
    rescue Ledger::InsufficientFunds
      :nsf
    end
    assert_equal 5, results.count(:ok)
    assert_equal 0, a.wallet.reload.balance_minor
    assert_equal 500_00, b.wallet.reload.balance_minor
  end

  test "hot merchant account: parallel refunds can never overdraw it" do
    m = Factory.merchant(fee_bps: 0)
    c = user
    fund(c, 1_000_00)
    pend = m.pending_account("live")
    Ledger.post!(kind: "payment", mode: "live", reference: "hotpay", lines: [Ledger.debit(c.wallet, 300_00), Ledger.credit(pend, 300_00)])
    results = in_threads(12) do |i|
      Ledger.post!(kind: "refund", mode: "live", reference: "hotref#{i}", lines: [Ledger.debit(pend, 100_00), Ledger.credit(c.wallet, 100_00)])
      :ok
    rescue Ledger::InsufficientFunds
      :nsf
    end
    assert_equal 3, results.count(:ok)
    assert_equal 0, pend.current_balance_minor
  end

  test "opposite-direction transfers do not deadlock (ordered locking)" do
    a, b = user, user
    fund(a, 1_000_00); fund(b, 1_000_00)
    results = in_threads(16) do |i|
      from, to = i.even? ? [a, b] : [b, a]
      Ledger.post!(kind: "transfer", mode: "live", reference: "x#{i}", lines: [Ledger.debit(from.wallet, 1_00), Ledger.credit(to.wallet, 1_00)])
      :ok
    end
    assert_equal [:ok] * 16, results
    assert_equal 2_000_00, a.wallet.reload.balance_minor + b.wallet.reload.balance_minor
  end

  test "a failed transfer inside the idempotency wrapper leaves no ghost row (regression)" do
    a, b = user, user
    fund(a, 50_00)
    res = Idempotency.run(scope: "user:#{a.id}", key: "ghost-check-1", fingerprint: "fp") do
      TransfersService.send_money!(sender: a, recipient_handle: b.email_address, amount_minor: 100_00)
      [201, {}]
    rescue TransfersService::Rejected => e
      [402, { "code" => e.code }]
    end
    assert_equal 402, res.status
    assert_equal 0, Transfer.count, "Transfer row must roll back with the failed ledger post"
    assert LedgerVerifier.call(mode: "live").checks[:no_ghost_records]
  end

  test "idempotency: 10 parallel requests with one key -> 1 transfer" do
    a, b = user, user
    fund(a, 1_000_00)
    results = in_threads(10) do
      Idempotency.run(scope: "user:#{a.id}", key: "same-key-123", fingerprint: "fp") do
        t = TransfersService.send_money!(sender: a, recipient_handle: b.email_address, amount_minor: 10_00)
        [201, { "id" => t.public_id }]
      end.status
    end
    assert_equal 1, Transfer.count
    assert_equal 990_00, a.wallet.reload.balance_minor
    assert(results.all? { |s| [201, 409].include?(s) })
  end
end
