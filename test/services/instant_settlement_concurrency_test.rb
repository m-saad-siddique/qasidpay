require "test_helper"

# Real threads, real commits: payments, the settler (twice, like relayer + sweep
# job racing) and refunds all hit one instant-settlement merchant at once.
class InstantSettlementConcurrencyTest < ActiveSupport::TestCase
  self.use_transactional_tests = false

  teardown do
    conn = ActiveRecord::Base.connection
    %w[postings journal_entries ledger_blocks].each { |t| conn.execute("ALTER TABLE #{t} DISABLE TRIGGER USER") }
    conn.execute("TRUNCATE chain_settlements, events, refunds, payment_intents, postings, journal_entries, ledger_blocks, accounts, merchants, sessions, users RESTART IDENTITY CASCADE")
    %w[postings journal_entries ledger_blocks].each { |t| conn.execute("ALTER TABLE #{t} ENABLE TRIGGER USER") }
  end

  test "parallel payments + two racing settlers + refunds: each payment settled exactly once, books balanced" do
    m = merchant.tap { |x| x.update!(settlement_speed: "instant") }
    customers = 6.times.map { user.tap { |u| fund(u, 100_000_00) } }
    stop = Concurrent::AtomicBoolean.new(false)
    settled = Concurrent::AtomicFixnum.new(0)
    settlers = 2.times.map do
      Thread.new do
        ActiveRecord::Base.connection_pool.with_connection do
          until stop.true? && PaymentIntent.where(settlement_state: "due").none?
            settled.increment(InstantSettlementService.settle_due!(limit: 50))
            sleep 0.005
          end
        end
      end
    end
    payers = 12.times.map do |i|
      Thread.new do
        ActiveRecord::Base.connection_pool.with_connection do
          5.times.map do |k|
            pi, _ = PaymentsService.create!(merchant: m, mode: "live", amount_minor: 1_000_00 + i * 100 + k)
            PaymentsService.confirm!(intent: pi, customer: customers[i % 6])
            PaymentsService.refund!(intent: pi.reload, amount_minor: 100_00) if k == 2   # refund racing the settler
            pi.id
          end
        end
      end
    end
    ids = payers.flat_map(&:value)
    stop.make_true
    settlers.each(&:join)

    assert_equal 60, ids.size
    assert_operator settled.value, :<=, 60, "settlers never double-settle (refunds settle the rest first)"
    assert_equal 60, PaymentIntent.where(settlement_state: "settled").count
    assert_equal 60, JournalEntry.where(kind: "settlement_instant").count
    assert_equal 60, Chain::Settlement.where(kind: "instant").count
    assert_equal 12, Chain::Settlement.where(kind: "refund").count
    assert_equal 0, m.pending_account("live").current_balance_minor
    net = PaymentIntent.where(id: ids).sum("amount_minor - fee_minor")
    assert_equal net - 12 * 100_00, m.settled_account("live").reload.balance_minor
    r = LedgerVerifier.call(mode: "live")
    %i[entry_hashes trial_balance balances safeguarding no_ghost_records instant_settlement].each { |k| assert r.checks[k], "#{k}: #{r.problems}" }
  end
end
