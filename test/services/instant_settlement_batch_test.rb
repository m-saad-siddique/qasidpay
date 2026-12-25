require "test_helper"

# W3: instant settlement in micro-batches (one transaction per batch, one entry and one
# deterministic reference per payment). Real commits: the SKIP LOCKED case needs a
# second connection holding a row lock.
class InstantSettlementBatchTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper
  self.use_transactional_tests = false

  teardown do
    conn = ActiveRecord::Base.connection
    %w[postings journal_entries ledger_blocks balance_checkpoints].each { |t| conn.execute("ALTER TABLE #{t} DISABLE TRIGGER USER") }
    conn.execute("TRUNCATE chain_settlements, events, webhook_deliveries, refunds, payment_intents, balance_checkpoints, postings, journal_entries, ledger_blocks, " \
                 "transfers, idempotency_keys, risk_alerts, accounts, merchants, sessions, users RESTART IDENTITY CASCADE")
    %w[postings journal_entries ledger_blocks balance_checkpoints].each { |t| conn.execute("ALTER TABLE #{t} ENABLE TRIGGER USER") }
  end

  def pay(m, c, amount)
    pi, _ = PaymentsService.create!(merchant: m, mode: "live", amount_minor: amount)
    PaymentsService.confirm!(intent: pi, customer: c)
    pi.reload
  end

  test "a batch settles every due payment with its own entry, exactly once, books green" do
    m = Factory.merchant(fee_bps: 200).tap { _1.update!(settlement_speed: "instant") }
    c = user.tap { fund(_1, 100_000_00) }
    pis = 7.times.map { |i| pay(m, c, 1_000_00 + i) }
    BalanceCheckpoint.capture!([m.pending_account("live").id])   # part of the history behind a checkpoint
    clear_enqueued_jobs
    assert_equal 7, InstantSettlementService.settle_due!(batch: 3)
    settled_events = Event.where(event_type: "payment_intent.settled")
    assert_equal 7, settled_events.count
    assert_equal 7, settled_events.unfanned.count, "events wait in the outbox for the sweeper"
    assert_empty enqueued_jobs, "no job per payment: the outbox sweeper handles fan-out"
    assert_equal 0, InstantSettlementService.settle_due!
    refs = JournalEntry.where(kind: "settlement_instant").pluck(:reference)
    assert_equal pis.map { "settle:instant:#{_1.public_id}" }.sort, refs.sort
    assert_equal 0, m.pending_account("live").current_balance_minor
    assert_equal pis.sum { _1.amount_minor - _1.fee_minor }, m.settled_account("live").reload.balance_minor
    r = LedgerVerifier.call(mode: "live")
    %i[trial_balance balances safeguarding instant_settlement balance_checkpoints].each { |k| assert r.checks[k], "#{k}: #{r.problems}" }
  end

  test "a payment locked elsewhere (e.g. being refunded) is skipped, not waited on, and settled next time" do
    m = Factory.merchant(fee_bps: 0).tap { _1.update!(settlement_speed: "instant") }
    c = user.tap { fund(_1, 10_000_00) }
    a, b = pay(m, c, 100_00), pay(m, c, 200_00)
    locked, release = Concurrent::CountDownLatch.new(1), Concurrent::CountDownLatch.new(1)
    holder = Thread.new do
      ActiveRecord::Base.connection_pool.with_connection do
        PaymentIntent.transaction { PaymentIntent.lock.find(a.id); locked.count_down; release.wait(10) }
      end
    end
    locked.wait(10)
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    assert_equal 1, InstantSettlementService.settle_due!
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0, :<, 2, "did not wait for the locked row"
    assert_equal %w[due settled], [a.reload.settlement_state, b.reload.settlement_state]
    release.count_down
    holder.join
    assert_equal 1, InstantSettlementService.settle_due!
    assert_equal "settled", a.reload.settlement_state
  end
end
