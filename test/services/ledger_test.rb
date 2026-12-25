require "test_helper"

class LedgerTest < ActiveSupport::TestCase
  test "a transfer moves money and keeps the books balanced" do
    a, b = user("Ali"), user("Bina")
    fund(a, 1_000_00)
    Ledger.post!(kind: "transfer", mode: "live", reference: "t1",
                 lines: [Ledger.debit(a.wallet, 300_00), Ledger.credit(b.wallet, 300_00)])
    assert_equal 700_00, a.wallet.reload.balance_minor
    assert_equal 300_00, b.wallet.reload.balance_minor
    assert LedgerVerifier.call(mode: "live").checks[:trial_balance]
  end

  test "unbalanced entries are refused in Ruby" do
    a, b = user, user
    assert_raises(Ledger::Unbalanced) do
      Ledger.post!(kind: "x", mode: "live", reference: "bad", lines: [Ledger.debit(a.wallet, 100), Ledger.credit(b.wallet, 99)])
    end
  end

  test "the database itself refuses an unbalanced entry (deferred trigger)" do
    a = user
    err = assert_raises(ActiveRecord::StatementInvalid) do
      JournalEntry.transaction do
        e = JournalEntry.create!(kind: "hack", mode: "live", reference: "raw", entry_hash: "x", created_at: Time.current)
        Posting.insert_all!([{ journal_entry_id: e.id, account_id: a.wallet.id, direction: "credit", amount_minor: 500, currency: "PKR", created_at: Time.current }])
        # Tests run inside a transaction that never commits, so force the deferred check now
        # (in production it fires at COMMIT).
        JournalEntry.connection.execute("SET CONSTRAINTS ALL IMMEDIATE")
      end
    end
    assert_match(/unbalanced journal entry/, err.message)
  end

  test "overdraft is refused" do
    a, b = user, user
    fund(a, 100_00)
    assert_raises(Ledger::InsufficientFunds) do
      Ledger.post!(kind: "transfer", mode: "live", reference: "t2", lines: [Ledger.debit(a.wallet, 100_01), Ledger.credit(b.wallet, 100_01)])
    end
    assert_equal 100_00, a.wallet.reload.balance_minor
  end

  test "the same reference can never post twice" do
    a, b = user, user
    fund(a, 100_00)
    lines = [Ledger.debit(a.wallet, 10_00), Ledger.credit(b.wallet, 10_00)]
    Ledger.post!(kind: "transfer", mode: "live", reference: "once", lines:)
    assert_raises(Ledger::DuplicateReference) { Ledger.post!(kind: "transfer", mode: "live", reference: "once", lines:) }
    assert_equal 90_00, a.wallet.reload.balance_minor
  end

  test "history is append-only" do
    a = user
    entry = fund(a, 50_00)
    # assert the MESSAGE, not just the class: the first trigger version raised
    # "record old has no field ledger_block_id" on postings and this test still passed.
    e1 = assert_raises(ActiveRecord::StatementInvalid) { ActiveRecord::Base.transaction(requires_new: true) { Posting.where(journal_entry_id: entry.id).update_all(amount_minor: 1) } }
    assert_match "ledger history is append-only (UPDATE on postings)", e1.message
    e2 = assert_raises(ActiveRecord::StatementInvalid) { ActiveRecord::Base.transaction(requires_new: true) { Posting.where(journal_entry_id: entry.id).delete_all } }
    assert_match "append-only (DELETE on postings)", e2.message
    e3 = assert_raises(ActiveRecord::StatementInvalid) { ActiveRecord::Base.transaction(requires_new: true) { JournalEntry.where(id: entry.id).delete_all } }
    assert_match "append-only (DELETE on journal_entries)", e3.message
  end

  test "sealing builds a hash chain and a verifiable merkle receipt" do
    a, b = user, user
    fund(a, 1_000_00)
    5.times { |i| Ledger.post!(kind: "transfer", mode: "live", reference: "s#{i}", lines: [Ledger.debit(a.wallet, 1_00), Ledger.credit(b.wallet, 1_00)]) }
    b1 = Ledger.seal!(mode: "live")
    fund(a, 1_00)
    b2 = Ledger.seal!(mode: "live")
    assert_equal b1.block_hash, b2.prev_hash
    r = Ledger.receipt_for(JournalEntry.find_by(reference: "s3"))
    assert Ledger::Merkle.verify_proof(r[:entry_hash], r[:proof], r[:merkle_root])
    assert LedgerVerifier.call(mode: "live").ok
  end

  test "verifier detects a posting edited behind the app's back" do
    a, b = user, user
    fund(a, 1_000_00)
    Ledger.post!(kind: "transfer", mode: "live", reference: "victim", lines: [Ledger.debit(a.wallet, 5_00), Ledger.credit(b.wallet, 5_00)])
    Ledger.seal!(mode: "live")
    conn = ActiveRecord::Base.connection
    conn.execute("ALTER TABLE postings DISABLE TRIGGER postings_append_only")
    entry = JournalEntry.find_by(reference: "victim")
    conn.execute("UPDATE postings SET amount_minor = 500000 WHERE journal_entry_id = #{entry.id}")
    conn.execute("ALTER TABLE postings ENABLE TRIGGER postings_append_only")
    r = LedgerVerifier.call(mode: "live")
    refute r.ok
    assert r.problems.any? { |p| p.include?("victim") }
  end
end
