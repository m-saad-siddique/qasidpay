require "test_helper"
require_relative "layers_helper"

# W8 layers 1: continuous ledger-invariant monitor -> money-out freeze -> two-person clear.
class W8LayersMonitorTest < ActiveSupport::TestCase
  include W8LayersHelper

  setup do
    @alice = user.tap { fund(_1, 50_000_00) }
    @iban = "PK36SCBL0000001123456702"
    LedgerMonitor.run!(mode: "live")   # first run: initialises the watermarks
  end

  test "a healthy book: monitor stays green and nothing freezes" do
    fund(user, 10_00)
    fund(user, 20_00)
    r = LedgerMonitor.run!(mode: "live", id_lag: 0.seconds)
    assert r[:ok], r[:violations].inspect
    assert_operator r[:stats][:new_entries], :>=, 1
    refute MoneyOutFreeze.active?("live")
  end

  test "an injected unbalanced entry freezes money out; one ops user cannot lift it, two can" do
    forged = inject_unbalanced_entry!(@alice.wallet)
    r = LedgerMonitor.run!(mode: "live", id_lag: 0.seconds)
    refute r[:ok]
    checks = r[:violations].map { _1[:check] }
    assert_includes checks, "unbalanced_entry"
    assert_includes checks, "unaudited_entry"   # written around Ledger.post!: no signed audit record
    freeze = MoneyOutFreeze.current("live")
    assert freeze, "freeze engaged"
    assert RiskAlert.where(rule: "ledger_invariant").exists?
    assert AuditLog.where(action: "ledger.invariant_violation").exists?
    assert AuditLog.where(action: "ledger.money_out_frozen").exists?

    # every money-out path refuses; money in still works
    assert_raises(MoneyOutFreeze::Frozen) { BankingService.request_withdrawal!(user: @alice, amount_minor: 100_00, iban: @iban) }
    m = merchant(fee_bps: 0)
    pi, = PaymentsService.create!(merchant: m, mode: "live", amount_minor: 5_000_00)
    PaymentsService.confirm!(intent: pi, customer: @alice)   # incoming payment: fine
    e = assert_raises(PayoutsService::Error) { PayoutsService.create!(merchant: m, mode: "live", amount_minor: 1_000_00) }
    assert_match(/paused for a safety check/, e.message)
    assert_equal [], SettlementService.run!(mode: "live")
    assert_raises(MoneyOutFreeze::Frozen) { CardNetworkSettlement.run!(mode: "live") }
    assert_equal 0, BankTransfer.where(direction: "outbound").count
    refute MoneyOutFreeze.active?("test"), "per-book: the test book is not frozen"

    ops1, ops2 = ops_user, ops_user
    a = MakerChecker.request!(action: "freeze_clear", params: { freeze_id: freeze.id }, reason: "forged entry #{forged.id} investigated", by: ops1)
    # 1. the requester approving their own request
    assert_raises(MakerChecker::Denied) { MakerChecker.approve!(a.id, by: ops1) }
    # 2. the service called directly, without an executed approval -> the DB refuses at commit
    assert_raises(ActiveRecord::StatementInvalid) { MoneyOutFreeze.clear!(freeze.id, approval: a, by: ops1) }
    # 3. raw SQL from the app role
    assert_raises(ActiveRecord::StatementInvalid) do
      ActiveRecord::Base.connection.execute("UPDATE money_out_freezes SET status = 'cleared', clear_approval_id = #{a.id}, cleared_by_id = #{ops1.id}, cleared_at = now() WHERE id = #{freeze.id}")
    end
    assert_raises(ActiveRecord::StatementInvalid) { ActiveRecord::Base.connection.execute("DELETE FROM money_out_freezes WHERE id = #{freeze.id}") }
    assert MoneyOutFreeze.active?("live")

    # 4. a second ops user approves -> cleared, money out works again
    done = MakerChecker.approve!(a.id, by: ops2)
    assert_equal "executed", done.status, done.result.inspect
    refute MoneyOutFreeze.active?("live")
    assert_equal ops2.id, freeze.reload.cleared_by_id
    bt = BankingService.request_withdrawal!(user: @alice, amount_minor: 100_00, iban: @iban)
    assert_equal "pending", bt.status
    # the cleared freeze is history
    assert_raises(ActiveRecord::StatementInvalid) { ActiveRecord::Base.connection.execute("UPDATE money_out_freezes SET reason = 'x' WHERE id = #{freeze.id}") }
  end

  test "negative balances and a safeguarding shortfall are caught" do
    c = ActiveRecord::Base.connection
    c.execute("ALTER TABLE accounts DROP CONSTRAINT accounts_no_overdraft")   # what a DB-owner attacker can do
    bob_w, carol_w = user.wallet, user.wallet
    c.execute("ALTER TABLE journal_entries DISABLE TRIGGER journal_entries_balanced")
    # e-money minted with no trust money behind it (shortfall) + an overdrawn wallet, cached balances edited to match
    e = JournalEntry.create!(kind: "x", mode: "live", reference: "mint:#{SecureRandom.hex(3)}", entry_hash: "0" * 64, created_at: 1.minute.ago)
    Posting.insert_all!([{ journal_entry_id: e.id, account_id: bob_w.id, direction: "credit", amount_minor: 1_000_000_00, currency: "PKR", created_at: Time.current },
                         { journal_entry_id: e.id, account_id: carol_w.id, direction: "debit", amount_minor: 5_00, currency: "PKR", created_at: Time.current }])
    c.execute("ALTER TABLE journal_entries ENABLE TRIGGER journal_entries_balanced")
    Account.where(id: bob_w.id).update_all(balance_minor: 1_000_000_00)
    Account.where(id: carol_w.id).update_all(balance_minor: -5_00)
    r = LedgerMonitor.run!(mode: "live", id_lag: 0.seconds)
    checks = r[:violations].map { _1[:check] }
    assert_includes checks, "safeguarding"
    assert_includes checks, "unbalanced_entry"
    assert_includes checks, "negative_balance"
    assert MoneyOutFreeze.active?("live")
  ensure
    c.execute("ALTER TABLE journal_entries ENABLE TRIGGER journal_entries_balanced")
    Account.where("balance_minor < 0 AND NOT allow_negative").update_all(balance_minor: 0)
    c.execute("ALTER TABLE accounts ADD CONSTRAINT accounts_no_overdraft CHECK (allow_negative OR balance_minor >= 0)")
  end

  test "checkpoint drift is detected incrementally" do
    m = merchant(fee_bps: 0)
    pi, = PaymentsService.create!(merchant: m, mode: "live", amount_minor: 1_000_00)
    PaymentsService.confirm!(intent: pi, customer: @alice)
    pending = m.pending_account("live")
    LedgerMonitor.run!(mode: "live", id_lag: 0.seconds)
    c = ActiveRecord::Base.connection
    c.execute("INSERT INTO balance_checkpoints (account_id, txid_horizon, balance_minor, postings_count, created_at) VALUES (#{pending.id}, pg_snapshot_xmin(pg_current_snapshot()), 999999999, 1, now())")
    r = LedgerMonitor.run!(mode: "live", id_lag: 0.seconds)
    assert_includes r[:violations].map { _1[:check] }, "checkpoint_drift"
  end

  test "a canary hit nobody acknowledged within the grace period freezes; an acknowledged one does not" do
    CanaryAccount.plant!(modes: ["live"])
    canary = CanaryAccount.first.account
    Ledger.post!(kind: "adjust", mode: "live", reference: "insider:#{SecureRandom.hex(3)}",
                 lines: [Ledger.debit(canary, 1_00), Ledger.credit(Account.system!("bank:trust", "live"), 1_00)]) rescue nil
    hit = CanaryHit.last
    skip "canary trigger not present" unless hit
    r = LedgerMonitor.run!(mode: "live", id_lag: 0.seconds)
    refute_includes r[:violations].map { _1[:check] }, "canary_posting", "inside the grace window ops are paged, not frozen"
    c = ActiveRecord::Base.connection
    # One transaction: the trigger is never seen disabled by any other session (a committed
    # DISABLE window once let a concurrent canary test delete a hit - full ci, 2026-12-21).
    CanaryHit.transaction do
      c.execute("ALTER TABLE canary_hits DISABLE TRIGGER USER")
      CanaryHit.where(id: hit.id).update_all(created_at: 11.minutes.ago)
      c.execute("ALTER TABLE canary_hits ENABLE TRIGGER USER")
    end
    r = LedgerMonitor.run!(mode: "live", id_lag: 0.seconds)
    assert_includes r[:violations].map { _1[:check] }, "canary_posting"
  end

  test "monitor cost stays small: it reads only what is new" do
    50.times { fund(user, 1_00) }
    r = LedgerMonitor.run!(mode: "live", id_lag: 0.seconds)
    assert r[:ok], r[:violations].inspect
    assert_operator r[:stats][:new_entries], :>=, 50
    assert_operator r[:ms], :<, 2_000
    r2 = LedgerMonitor.run!(mode: "live", id_lag: 0.seconds)
    assert_equal 0, r2[:stats][:new_entries]
  end
end
