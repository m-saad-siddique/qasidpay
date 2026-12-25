require "test_helper"
require_relative "layers_helper"

# W8 layers 6: write-ahead signed audit of every journal entry (LedgerAudit) - per-entry MAC in the
# same transaction, hash chain signed by the vault in batches, head folded into the anchored block.
class W8LayersAuditTest < ActiveSupport::TestCase
  include W8LayersHelper

  setup do
    @u = user
    5.times { fund(@u, 1_000_00) }
  end

  def raw(sql) = ActiveRecord::Base.connection.execute(sql)
  # the db server is shared with the running stack, whose open transactions hold the snapshot xmin
  # back; these tests are non-transactional, so every record written so far has committed
  def done = raw("SELECT COALESCE(max(txid)::text::bigint, 0) + 1 AS t FROM ledger_audit_records").first["t"].to_i

  test "every entry gets its record in the same transaction; a failed post leaves neither" do
    assert_equal JournalEntry.count, LedgerAuditRecord.count
    rec = LedgerAuditRecord.last
    e = rec.journal_entry
    assert_equal [e.reference, e.kind, e.entry_hash], [rec.reference, rec.kind, rec.entry_hash]
    assert_equal 64, rec.mac.size
    before = LedgerAuditRecord.count
    assert_raises(Ledger::InsufficientFunds) do
      Ledger.post!(kind: "transfer", mode: "live", reference: "x:#{SecureRandom.hex(3)}", lines: [Ledger.debit(user.wallet, 1_00), Ledger.credit(@u.wallet, 1_00)])
    end
    assert_equal before, LedgerAuditRecord.count
    assert_raises(ActiveRecord::StatementInvalid) { raw("UPDATE ledger_audit_records SET kind = 'x' WHERE id = #{rec.id}") }
    assert_raises(ActiveRecord::StatementInvalid) { raw("DELETE FROM ledger_audit_records WHERE id = #{rec.id}") }
  end

  test "seal chains + signs the finished records, the block commits to the head, verifier is green" do
    s1 = LedgerAudit.seal!(mode: "live", horizon: done)
    assert s1
    assert_equal 5, s1.records_count
    assert LedgerAudit.signature_valid?(s1)
    fund(@u, 1_00)
    s2 = LedgerAudit.seal!(mode: "live", horizon: done)
    assert_equal s1.head, s2.prev_head
    assert_nil LedgerAudit.seal!(mode: "live", horizon: done), "nothing new -> no seal"
    block = Ledger.seal!(mode: "live")
    assert_equal s2.anchor_label, block.audit_head
    expect = Ledger.block_hash(height: block.height, mode: "live", prev_hash: block.prev_hash, merkle_root: block.merkle_root,
                               entries_count: block.entries_count, sealed_at: block.sealed_at, audit_head: block.audit_head)
    assert_equal expect, block.block_hash
    refute_equal expect, Ledger.block_hash(height: block.height, mode: "live", prev_hash: block.prev_hash, merkle_root: block.merkle_root,
                                          entries_count: block.entries_count, sealed_at: block.sealed_at)
    ok, problems, stats = LedgerAudit.check(mode: "live")
    assert ok, problems.inspect
    assert_equal 2, stats[:seals]
    v = LedgerVerifier.call(mode: "live")
    assert v.checks[:audit_chain], v.problems.inspect
    assert v.checks[:chain], v.problems.inspect
  end

  def tamper(table, set, where)
    raw("ALTER TABLE #{table} DISABLE TRIGGER USER")
    raw("UPDATE #{table} SET #{set} WHERE #{where}")
  ensure
    raw("ALTER TABLE #{table} ENABLE TRIGGER USER")
  end

  test "tampering is detected: a record's MAC, an entry's reference, a posting, a seal, a deleted record" do
    LedgerAudit.seal!(mode: "live", horizon: done)
    recs = LedgerAuditRecord.order(:id).to_a
    tamper("ledger_audit_records", "mac = repeat('0', 64)", "id = #{recs[0].id}")
    tamper("journal_entries", "reference = 'rewritten'", "id = #{recs[1].journal_entry_id}")
    tamper("postings", "amount_minor = amount_minor + 1", "journal_entry_id = #{recs[2].journal_entry_id} AND direction = 'credit'")
    ok, problems, = LedgerAudit.check(mode: "live")
    refute ok
    joined = problems.join("\n")
    assert_match(/record #{recs[0].id}.*MAC invalid/, joined)
    assert_match(/entry #{recs[1].journal_entry_id}.*no longer matches/, joined)
    assert_match(/entry #{recs[2].journal_entry_id}.*postings no longer match/, joined)
    assert_match(/seal 1: head mismatch/, joined)

    raw("ALTER TABLE ledger_audit_records DISABLE TRIGGER USER")
    raw("DELETE FROM ledger_audit_records WHERE id = #{recs[3].id}")
    raw("ALTER TABLE ledger_audit_records ENABLE TRIGGER USER")
    tamper("ledger_audit_seals", "head = repeat('1', 64)", "seq = 1")
    _, problems, = LedgerAudit.check(mode: "live")
    assert_match(/seal 1: covers 4 records now, signed 5/, problems.join("\n"))
    assert_match(/seal 1: signature invalid/, problems.join("\n"))
    refute LedgerVerifier.call(mode: "live").checks[:audit_chain]
  end

  test "the monitor sees a broken seal or a forged record within one run and freezes money out" do
    LedgerMonitor.run!(mode: "live")
    fund(@u, 2_00)
    rec = LedgerAuditRecord.last
    tamper("ledger_audit_records", "mac = repeat('a', 64)", "id = #{rec.id}")
    LedgerAudit.seal!(mode: "live", horizon: done)
    r = LedgerMonitor.run!(mode: "live", id_lag: 0.seconds)
    assert_includes r[:violations].map { _1[:check] }, "audit_record_invalid"
    assert MoneyOutFreeze.active?("live")
  end

  test "MAC on the hot path never calls the vault (key cached) and stays cheap" do
    LedgerAudit.mac_key
    calls = 0
    # Structural guarantee, independent of host load: after the first derivation no MAC touches the vault.
    stub_singleton(LedgerAudit, :derive_mac_key, ->(*) { calls += 1; raise "vault called on the hot path" }) do
      t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      1_000.times { |i| LedgerAudit.mac_for(LedgerAudit.mac_key.first, entry_id: i, mode: "live", reference: "r#{i}", kind: "k", lines_digest: "d", entry_hash: "h") }
      per = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t) / 1_000 * 1e6
      assert_equal 0, calls
      # Gross-regression bound only (an HMAC is ~5-50 us; a vault round trip is >= 1 ms). The old
      # 200 us bound flaked at host load 30+ (W12 ci run: 396 us), so it is not a latency SLO.
      assert_operator per, :<, 1_000, "#{per.round(1)} us per MAC - is the key cached?"
    end
  end
end
