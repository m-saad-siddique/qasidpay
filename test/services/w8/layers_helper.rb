# Shared by test/services/w8/layers_*_test.rb (W8 layers - controls). These tests commit for real
# (deferred DB triggers, txid horizons and real threads only work with commits), so each file
# truncates what it wrote afterwards (the ci role owns the test DB; TRUNCATE fires no row triggers).
module W8LayersHelper
  TABLES = %w[ledger_audit_seals ledger_audit_records ledger_monitor_states money_out_freezes merchant_breakers
              bank_transfers settlement_batches ops_approvals postings journal_entries ledger_blocks balance_checkpoints
              canary_hits canary_accounts transfers idempotency_keys risk_alerts risk_cases refunds disputes payment_intents
              chain_settlements events notifications audit_logs accounts merchants sessions users].freeze

  def self.included(base)
    base.use_transactional_tests = false
    base.teardown { W8LayersHelper.wipe! }
    base.setup { W8LayersHelper.wipe!; LedgerAudit.reset_keys! }
  end

  def self.wipe!
    have = ActiveRecord::Base.connection.tables
    ActiveRecord::Base.connection.execute("TRUNCATE #{(TABLES & have).join(', ')} RESTART IDENTITY CASCADE")
  end

  def ops_user(name = "Ops #{SecureRandom.hex(2)}")
    user(name).tap { _1.update!(role: "ops") }
  end

  def in_threads(n)
    gate = Concurrent::CountDownLatch.new(1)
    threads = n.times.map { |i| Thread.new { ActiveRecord::Base.connection_pool.with_connection { gate.wait; yield i } } }
    gate.count_down
    threads.map(&:value)
  end

  # What an attacker with the DB owner's rights can do: write an entry around Ledger.post!
  # (balance trigger disabled) - one debit, no credit, no audit record.
  def inject_unbalanced_entry!(account, amount = 1_234_00, mode: "live")
    c = ActiveRecord::Base.connection
    c.execute("ALTER TABLE journal_entries DISABLE TRIGGER journal_entries_balanced")
    e = JournalEntry.create!(kind: "adjustment", mode:, reference: "forged:#{SecureRandom.hex(4)}", entry_hash: "0" * 64, created_at: 1.minute.ago)
    Posting.insert_all!([{ journal_entry_id: e.id, account_id: account.id, direction: "debit", amount_minor: amount, currency: account.currency, created_at: Time.current }])
    e
  ensure
    c.execute("ALTER TABLE journal_entries ENABLE TRIGGER journal_entries_balanced")
  end

end
