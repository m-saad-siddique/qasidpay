require "test_helper"

# W6: the ChainSweepJob safety net and the relayer's settler no longer wait on each
# other's merchant-balance locks. Real threads + real commits.
class W6SweepTest < ActiveSupport::TestCase
  self.use_transactional_tests = false

  teardown do
    conn = ActiveRecord::Base.connection
    %w[postings journal_entries ledger_blocks balance_checkpoints].each { |t| conn.execute("ALTER TABLE #{t} DISABLE TRIGGER USER") }
    attempts = 0
    begin
      conn.execute("TRUNCATE chain_settlements, events, webhook_deliveries, refunds, payment_intents, balance_checkpoints, postings, journal_entries, ledger_blocks, " \
                 "transfers, idempotency_keys, risk_alerts, accounts, merchants, sessions, users RESTART IDENTITY CASCADE")
    rescue ActiveRecord::Deadlocked, ActiveRecord::LockWaitTimeout, ActiveRecord::QueryCanceled   # a thread left by another test file, or a very busy host
      retry if (attempts += 1) < 5
      raise
    end
    %w[postings journal_entries ledger_blocks balance_checkpoints].each { |t| conn.execute("ALTER TABLE #{t} ENABLE TRIGGER USER") }
  end

  def instant_merchant = Factory.merchant(fee_bps: 100).tap { _1.update!(settlement_speed: "instant") }

  def pay(m, c, amount, ago: 0)
    pi, = PaymentsService.create!(merchant: m, mode: "live", amount_minor: amount)
    PaymentsService.confirm!(intent: pi, customer: c)
    pi.reload.tap { _1.update_columns(succeeded_at: ago.seconds.ago) if ago.positive? }
  end

  def elapsed = (t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC); yield; Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0)

  test "with a live relayer the sweep leaves fresh payments alone and takes only those past the grace window" do
    m = instant_merchant
    c = user.tap { fund(_1, 100_000_00) }
    fresh, old = pay(m, c, 100_00), pay(m, c, 200_00, ago: 60)
    stub_singleton(Chain::Relayer, :leader_alive?, -> { true }) { assert_equal 1, InstantSettlementService.sweep! }
    assert_equal %w[due settled], [fresh.reload.settlement_state, old.reload.settlement_state]
    stub_singleton(Chain::Relayer, :leader_alive?, -> { false }) { assert_equal 1, InstantSettlementService.sweep! }
    assert_equal "settled", fresh.reload.settlement_state, "no relayer: no grace, nothing is left behind"
  end

  test "a merchant whose balance locks are held (relayer mid-batch) is skipped at once, others still settle, nothing lost" do
    busy, calm = instant_merchant, instant_merchant
    c = user.tap { fund(_1, 100_000_00) }
    b1, b2 = pay(busy, c, 100_00, ago: 60), pay(busy, c, 150_00, ago: 60)
    k1 = pay(calm, c, 300_00, ago: 60)
    busy.settled_account("live"); busy.receivable_account("live")   # the accounts exist (committed) before the relayer locks them
    locked, release = Concurrent::CountDownLatch.new(1), Concurrent::CountDownLatch.new(1)
    relayer = Thread.new do
      ActiveRecord::Base.connection_pool.with_connection do
        Account.transaction do
          InstantSettlementService.lock_merchant_balances!(busy.settled_account("live"), busy.receivable_account("live"))
          locked.count_down
          release.wait(10)
        end
      end
    end
    locked.wait(10)
    settled = nil
    t = elapsed { stub_singleton(Chain::Relayer, :leader_alive?, -> { true }) { settled = InstantSettlementService.sweep! } }
    assert_operator t, :<, 1.0, "the sweep never waits for the relayer's locks (took #{t.round(2)} s)"
    assert_equal 1, settled
    assert_equal %w[due due settled], [b1, b2, k1].map { _1.reload.settlement_state }
    release.count_down
    relayer.join
    assert_equal 2, InstantSettlementService.settle_due!, "the relayer (or the next sweep) settles them"
    assert_equal 3, JournalEntry.where(kind: "settlement_instant").count
  end

  test "the advisory lock on the hot pending account counts as busy too" do
    m = instant_merchant
    c = user.tap { fund(_1, 10_000_00) }
    pi = pay(m, c, 100_00, ago: 60)
    locked, release = Concurrent::CountDownLatch.new(1), Concurrent::CountDownLatch.new(1)
    holder = Thread.new do
      ActiveRecord::Base.connection_pool.with_connection do
        Account.transaction do
          Account.connection.execute(Account.sanitize_sql_array(["SELECT pg_advisory_xact_lock(?, 0)::text", m.pending_account("live").id]))
          locked.count_down
          release.wait(10)
        end
      end
    end
    locked.wait(10)
    t = elapsed { assert_equal 0, InstantSettlementService.settle_due!(skip_busy: true) }
    assert_operator t, :<, 1.0
    release.count_down
    holder.join
    assert_equal 1, InstantSettlementService.settle_due!(skip_busy: true)
    assert_equal "settled", pi.reload.settlement_state
  end

  test "relayer and sweep racing over the same due payments: each settled exactly once, none lost, books green" do
    ms = 3.times.map { instant_merchant }
    c = user.tap { fund(_1, 1_000_000_00) }
    pis = 45.times.map { |i| pay(ms[i % 3], c, 100_00 + i, ago: 60) }
    go = Concurrent::CountDownLatch.new(1)
    results = Concurrent::Array.new
    threads = [
      -> { 3.times { results << InstantSettlementService.settle_due!(batch: 10) } },                         # relayer
      -> { 3.times { results << InstantSettlementService.settle_due!(older_than: 15.seconds, skip_busy: true) } }, # sweep
      -> { 3.times { results << InstantSettlementService.settle_due!(older_than: 15.seconds, skip_busy: true) } }  # a second sweep (job retried)
    ].map { |body| Thread.new { ActiveRecord::Base.connection_pool.with_connection { go.wait; body.call } } }
    go.count_down
    threads.each(&:join)
    InstantSettlementService.settle_due!   # anything skipped in the race
    assert_operator results.sum, :<=, 45, "no payment counted twice"
    assert pis.all? { _1.reload.settlement_state == "settled" }
    refs = JournalEntry.where(kind: "settlement_instant").pluck(:reference)
    assert_equal 45, refs.size
    assert_equal 45, refs.uniq.size
    assert_equal 45, Chain::Settlement.where(kind: "instant").count
    r = LedgerVerifier.call(mode: "live")
    %i[trial_balance balances safeguarding instant_settlement].each { |k| assert r.checks[k], "#{k}: #{r.problems}" }
  end
end
