require "test_helper"

# W3: hot-account balance checkpoints. Real threads + real commits, because the
# whole point is what happens with transactions that are still open.
class BalanceCheckpointTest < ActiveSupport::TestCase
  self.use_transactional_tests = false

  teardown do
    conn = ActiveRecord::Base.connection
    %w[postings journal_entries ledger_blocks].each { |t| conn.execute("ALTER TABLE #{t} DISABLE TRIGGER USER") }
    conn.execute("TRUNCATE balance_checkpoints, postings, journal_entries, ledger_blocks, transfers, idempotency_keys, risk_alerts, accounts, merchants, sessions, users RESTART IDENTITY CASCADE")
    %w[postings journal_entries ledger_blocks].each { |t| conn.execute("ALTER TABLE #{t} ENABLE TRIGGER USER") }
  end

  setup do
    @m = Factory.merchant(fee_bps: 0)
    @c = user
    fund(@c, 100_000_00)
    @pend = @m.pending_account("live")
  end

  def pay(amount, ref = SecureRandom.hex(6), payer: @c)
    Ledger.post!(kind: "payment", mode: "live", reference: "cp:#{ref}", lines: [Ledger.debit(payer.wallet, amount), Ledger.credit(@pend, amount)])
  end

  test "balance = checkpoint + tail, always equal to the full re-sum" do
    5.times { pay(100_00) }
    assert_equal 1, BalanceCheckpoint.capture!([@pend.id])
    cp = BalanceCheckpoint.where(account: @pend).sole
    assert_equal 500_00, cp.balance_minor
    assert_equal 5, cp.postings_count
    3.times { pay(10_00) }
    assert_equal 530_00, @pend.current_balance_minor
    assert_equal @pend.balance_from_all_postings, @pend.current_balance_minor
    assert_equal 0, BalanceCheckpoint.capture!([@pend.id], min_new_postings: 4)   # only 3 new: skipped
    assert_equal 1, BalanceCheckpoint.capture!([@pend.id])
    assert_equal 530_00, BalanceCheckpoint.where(account: @pend).order(:id).last.balance_minor
    assert_equal 8, BalanceCheckpoint.where(account: @pend).order(:id).last.postings_count
    assert LedgerVerifier.call(mode: "live").checks[:balance_checkpoints]
  end

  test "a posting whose transaction is still open when the checkpoint is cut is never lost" do
    pay(100_00)
    other = user.tap { fund(_1, 1_000_00) }   # the slow transaction holds @c's wallet lock
    started, release = Concurrent::CountDownLatch.new(1), Concurrent::CountDownLatch.new(1)
    slow = Thread.new do
      ActiveRecord::Base.connection_pool.with_connection do
        ActiveRecord::Base.transaction do
          pay(7_00, "slow")        # lower posting id than the next one ...
          started.count_down
          release.wait(10)         # ... but it commits AFTER the checkpoint
        end
      end
    end
    started.wait(10)
    pay(50_00, "fast", payer: other) # higher id, commits first (credits to a hot account take no lock)
    BalanceCheckpoint.capture!([@pend.id])
    cp = BalanceCheckpoint.where(account: @pend).order(:id).last
    # The horizon stops at the oldest transaction still open (the slow one), so neither
    # its posting nor the later "fast" one is inside the checkpoint: both are tail.
    assert_equal 100_00, cp.balance_minor
    assert_equal 157_00 - 7_00, @pend.current_balance_minor
    release.count_down
    slow.join
    # An id-based checkpoint ("postings up to id N") would have skipped the slow posting forever.
    slow_posting = Posting.joins(:journal_entry).find_by(journal_entries: { reference: "cp:slow" }, account_id: @pend.id)
    assert slow_posting.id < Posting.joins(:journal_entry).find_by(journal_entries: { reference: "cp:fast" }, account_id: @pend.id).id
    assert_equal 157_00, @pend.current_balance_minor
    assert_equal @pend.balance_from_all_postings, @pend.current_balance_minor
    assert_equal 1, BalanceCheckpoint.capture!([@pend.id])
    assert_equal 157_00, BalanceCheckpoint.uncached { BalanceCheckpoint.where(account: @pend).order(:id).last.balance_minor }
    assert LedgerVerifier.call(mode: "live").checks[:balance_checkpoints]
  end

  test "hot-account debits still cannot overdraw it when its balance comes from a checkpoint" do
    3.times { pay(100_00) }
    BalanceCheckpoint.capture!([@pend.id])
    gate = Concurrent::CountDownLatch.new(1)
    results = 10.times.map do |i|
      Thread.new do
        ActiveRecord::Base.connection_pool.with_connection do
          gate.wait
          Ledger.post!(kind: "refund", mode: "live", reference: "cpref#{i}", lines: [Ledger.debit(@pend, 100_00), Ledger.credit(@c.wallet, 100_00)])
          :ok
        rescue Ledger::InsufficientFunds
          :nsf
        end
      end
    end
    gate.count_down
    assert_equal 3, results.map(&:value).count(:ok)
    assert_equal 0, @pend.current_balance_minor
  end

  test "checkpoints are append-only and the transaction id cannot be forged" do
    pay(100_00)
    BalanceCheckpoint.capture!([@pend.id])
    cp = BalanceCheckpoint.last
    assert_raises(ActiveRecord::StatementInvalid) { BalanceCheckpoint.where(id: cp.id).update_all(balance_minor: 1) }
    assert_raises(ActiveRecord::StatementInvalid) { BalanceCheckpoint.where(id: cp.id).delete_all }
    entry = pay(1_00)
    forged = Posting.connection.select_value("SELECT txid::text FROM postings WHERE journal_entry_id = #{entry.id.to_i} LIMIT 1")
    refute_equal "0", forged
    Posting.transaction do
      e = JournalEntry.create!(kind: "x", mode: "live", reference: "forge", entry_hash: "x", created_at: Time.current)
      Posting.connection.execute("INSERT INTO postings (journal_entry_id, account_id, direction, amount_minor, created_at, txid) VALUES " \
                                 "(#{e.id.to_i}, #{@pend.id.to_i}, 'credit', 5, now(), '1'), (#{e.id.to_i}, #{@c.wallet.id.to_i}, 'debit', 5, now(), '1')")
      assert_equal 0, Posting.where(journal_entry_id: e.id).where("txid = '1'::xid8").count, "trigger overwrites a client txid"
      raise ActiveRecord::Rollback
    end
  end

  test "verifier catches a checkpoint that disagrees with the postings" do
    pay(100_00)
    BalanceCheckpoint.capture!([@pend.id])
    conn = ActiveRecord::Base.connection
    conn.execute("ALTER TABLE balance_checkpoints DISABLE TRIGGER USER")
    conn.execute("UPDATE balance_checkpoints SET balance_minor = balance_minor + 1")
    conn.execute("ALTER TABLE balance_checkpoints ENABLE TRIGGER USER")
    r = LedgerVerifier.call(mode: "live")
    refute r.checks[:balance_checkpoints]
    assert r.problems.any? { _1.include?("checkpoint") }
  end
end
