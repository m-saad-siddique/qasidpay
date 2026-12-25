require "test_helper"

# W3: RiskCasesService.attach! locked the user row FOR UPDATE. Every transaction that
# inserts a row referencing the user (its own risk alert, a transfer) holds FOR KEY SHARE
# on that row until COMMIT, so two velocity alerts for one user deadlocked under load
# (seen in the W3 benchmarks), and attach! waited for every in-flight transfer of the user.
class RiskCaseLockTest < ActiveSupport::TestCase
  self.use_transactional_tests = false

  teardown do
    conn = ActiveRecord::Base.connection
    %w[postings journal_entries ledger_blocks balance_checkpoints audit_logs].each { |t| conn.execute("ALTER TABLE #{t} DISABLE TRIGGER USER") }
    conn.execute("TRUNCATE postings, journal_entries, ledger_blocks, balance_checkpoints, transfers, idempotency_keys, risk_alerts, risk_cases, " \
                 "events, notifications, audit_logs, accounts, merchants, devices, sessions, users RESTART IDENTITY CASCADE")
    %w[postings journal_entries ledger_blocks balance_checkpoints audit_logs].each { |t| conn.execute("ALTER TABLE #{t} ENABLE TRIGGER USER") }
  end

  def alert_for(u) = RiskAlert.create!(user: u, rule: "velocity", severity: "high", decision: "blocked", details: { message: "test" })

  test "two alerts for the same user, attached at the same moment: no deadlock, one case" do
    u = user("Busy Sender")
    barrier = Concurrent::CyclicBarrier.new(2)
    threads = 2.times.map do
      Thread.new do
        ActiveRecord::Base.connection_pool.with_connection do
          ActiveRecord::Base.transaction do
            a = alert_for(u)      # FK check: this transaction now holds FOR KEY SHARE on the user row
            barrier.wait(5)       # both transactions hold it -> the interleaving that deadlocked
            RiskCasesService.attach!(a)
          end
          :ok
        rescue ActiveRecord::Deadlocked
          :deadlock
        end
      end
    end
    assert_equal [:ok, :ok], threads.map(&:value)
    assert_equal 1, RiskCase.where(user: u).count
    assert_equal 2, RiskAlert.where(user: u).where.not(risk_case_id: nil).count
  end

  test "attaching a case does not wait for the user's in-flight transfer" do
    u, friend = user("Sender"), user("Friend")
    inserted, release = Concurrent::CountDownLatch.new(1), Concurrent::CountDownLatch.new(1)
    transfer = Thread.new do
      ActiveRecord::Base.connection_pool.with_connection do
        ActiveRecord::Base.transaction do
          Transfer.create!(sender: u, recipient: friend, amount_minor: 100_00, mode: "live", status: "completed")
          inserted.count_down
          release.wait(10)   # transfer still open: holds FOR KEY SHARE on the sender's row
        end
      end
    end
    inserted.wait(5)
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    kase = RiskCasesService.attach!(alert_for(u))
    waited = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    release.count_down
    transfer.join
    assert kase.persisted?
    assert_operator waited, :<, 1.0, "attach! waited #{waited.round(2)} s for an unrelated open transfer"
  end
end
