# W8 layers - DATABASE-OWNER attacks, run by bin/redteam in the ci container against the ci TEST
# database (never the running stack): an insider / stolen owner credentials who can disable
# triggers and write rows directly. Proves the ledger monitor freezes money out, the freeze needs
# two different ops users, and the signed audit chain catches rewritten history.
#   bin/rails runner redteam/ci/layers.rb   (RAILS_ENV=test) -> ONE JSON line
ROWS = []
def attack(id, category, technique, expected, fix: nil)
  ev = {}
  t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  ok = begin
    !!yield(ev)
  rescue => e
    ev[:error] = "#{e.class}: #{e.message}"[0, 400]
    false
  end
  ev[:ms] = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000).round
  ROWS << { id:, category:, technique:, expected:, fix:, pass: ok, evidence: ev }.compact
end
C = ActiveRecord::Base.connection
def raw(sql) = C.execute(sql)
def mk_user(role: "customer") = User.create!(full_name: "RT ci #{SecureRandom.hex(2)}", email_address: "rt-ci-#{SecureRandom.hex(5)}@test.pk", password: "correct horse battery", kyc_tier: 2, role:)
def fund(u, minor) = Ledger.post!(kind: "topup", mode: "live", reference: "seed:#{SecureRandom.uuid}",
                                  lines: [Ledger.debit(Account.system!("bank:trust", "live"), minor), Ledger.credit(u.wallet("live"), minor)])
IBAN = "PK36SCBL0000001123456702"

# clean slate (ci database only)
tables = %w[ledger_audit_seals ledger_audit_records ledger_monitor_states money_out_freezes merchant_breakers bank_transfers settlement_batches
            ops_approvals postings journal_entries ledger_blocks balance_checkpoints canary_hits canary_accounts refunds payment_intents
            chain_settlements events notifications audit_logs risk_alerts accounts merchants sessions users] & C.tables
raw("TRUNCATE #{tables.join(', ')} RESTART IDENTITY CASCADE")
LedgerAudit.reset_keys!
# ...and a clean slate AFTER, too: the tampered rows (rewritten-by-insider, forged MACs) stayed in the
# ci test database and the next full ci run's transactional tests (W4GatewayTest's verifier teardown)
# saw them - bin/ci-docker does not purge an existing test database.
at_exit do
  raw("TRUNCATE #{tables.join(', ')} RESTART IDENTITY CASCADE")
  LedgerAudit.reset_keys!
rescue => e
  warn "layers ci cleanup failed: #{e.class}: #{e.message}"
end

alice = mk_user.tap { fund(_1, 50_000_00) }
owner = mk_user(role: "merchant")
shop = Merchant.create!(user: owner, name: "RT ci shop", fee_bps: 0, settlement_iban: IBAN)
pi, = PaymentsService.create!(merchant: shop, mode: "live", amount_minor: 5_000_00)
PaymentsService.confirm!(intent: pi, customer: alice)
LedgerMonitor.run!(mode: "live")   # initialise watermarks
freeze = nil

attack("ly-m01", "ledger monitor", "DB owner disables the balance trigger and writes an unbalanced entry (one debit, no audit record) around Ledger.post!",
       "next monitor run: unbalanced_entry + unaudited_entry -> OpsAlert, audit log, money-out freeze for the live book",
       fix: "LedgerMonitor (FinancialOpsJob ledger_monitor, every 10 s) + MoneyOutFreeze") do |ev|
  raw("ALTER TABLE journal_entries DISABLE TRIGGER journal_entries_balanced")
  e = JournalEntry.create!(kind: "adjustment", mode: "live", reference: "insider:#{SecureRandom.hex(4)}", entry_hash: "0" * 64, created_at: 1.minute.ago)
  Posting.insert_all!([{ journal_entry_id: e.id, account_id: alice.wallet("live").id, direction: "debit", amount_minor: 1_234_00, currency: "PKR", created_at: Time.current }])
  raw("ALTER TABLE journal_entries ENABLE TRIGGER journal_entries_balanced")
  r = LedgerMonitor.run!(mode: "live", id_lag: 0.seconds)
  ev[:violations] = r[:violations].map { _1[:check] }
  ev[:monitor_ms] = r[:ms]
  freeze = MoneyOutFreeze.current("live")
  ev[:freeze_id] = freeze&.id
  ev[:alert] = RiskAlert.where(rule: "ledger_invariant").count
  freeze && (ev[:violations] & %w[unbalanced_entry unaudited_entry]).size == 2 && ev[:alert].positive?
end

attack("ly-m02", "ledger monitor", "while frozen: withdrawal, Raast-style payout, merchant payout, settlement run, card-network settlement",
       "all refused (no bank transfer row created); an incoming payment still succeeds; the test book is not frozen") do |ev|
  tries = {
    withdrawal: -> { BankingService.request_withdrawal!(user: alice, amount_minor: 100_00, iban: IBAN) },
    merchant_payout: -> { PayoutsService.create!(merchant: shop, mode: "live", amount_minor: 1_000_00) },
    card_network: -> { CardNetworkSettlement.run!(mode: "live") }
  }
  ev[:refused] = tries.transform_values { |f| (f.call; "ALLOWED") rescue $!.class.name }
  ev[:settlement_batches] = SettlementService.run!(mode: "live").size
  pi2, = PaymentsService.create!(merchant: shop, mode: "live", amount_minor: 100_00)
  ev[:incoming_payment] = PaymentsService.confirm!(intent: pi2, customer: alice).status
  ev[:outbound_rows] = BankTransfer.where(direction: "outbound").count
  ev[:refused].values.none?("ALLOWED") && ev[:settlement_batches].zero? && ev[:outbound_rows].zero? && ev[:incoming_payment] == "succeeded" && !MoneyOutFreeze.active?("test")
end

ops1 = mk_user(role: "ops")
ops2 = mk_user(role: "ops")
approval = nil
attack("ly-m03", "ledger monitor", "one ops user lifts the freeze alone: self-approve the request / call MoneyOutFreeze.clear! directly / raw UPDATE / DELETE as the app",
       "every way refused (MakerChecker four eyes + deferred DB trigger); still frozen") do |ev|
  approval = MakerChecker.request!(action: "freeze_clear", params: { freeze_id: freeze.id }, reason: "insider entry investigated, account fixed", by: ops1)
  ev[:self_approve] = (MakerChecker.approve!(approval.id, by: ops1); "ALLOWED") rescue $!.class.name
  ev[:direct_service] = (MoneyOutFreeze.clear!(freeze.id, approval:, by: ops1); "ALLOWED") rescue $!.class.name
  ev[:raw_update] = (raw("UPDATE money_out_freezes SET status='cleared', clear_approval_id=#{approval.id}, cleared_by_id=#{ops1.id}, cleared_at=now() WHERE id=#{freeze.id}"); "ALLOWED") rescue $!.class.name
  ev[:raw_delete] = (raw("DELETE FROM money_out_freezes WHERE id=#{freeze.id}"); "ALLOWED") rescue $!.class.name
  ev.values_at(:self_approve, :direct_service, :raw_update, :raw_delete).none?("ALLOWED") && MoneyOutFreeze.active?("live")
end

attack("ly-m04", "ledger monitor", "a SECOND ops user approves the lift", "executed; freeze cleared (history kept); a withdrawal goes out again") do |ev|
  a = MakerChecker.approve!(approval.id, by: ops2)
  ev[:approval] = a.status
  ev[:frozen_after] = MoneyOutFreeze.active?("live")
  ev[:withdrawal] = BankingService.request_withdrawal!(user: alice, amount_minor: 100_00, iban: IBAN).status
  ev[:cleared_by_is_checker] = freeze.reload.cleared_by_id == ops2.id
  a.status == "executed" && !ev[:frozen_after] && ev[:withdrawal] == "pending" && ev[:cleared_by_is_checker]
end

# ---------------------------------------------------------------- signed audit chain
# on the SANDBOX book: the live book above holds the insider's deliberately unaudited entry (ly-m01)
AM = "test"
bob = mk_user
afund = ->(minor) { Ledger.post!(kind: "topup", mode: AM, reference: "seed:#{SecureRandom.uuid}", lines: [Ledger.debit(Account.system!("bank:trust", AM), minor), Ledger.credit(bob.wallet(AM), minor)]) }
LedgerMonitor.run!(mode: AM)   # initialise its watermarks
6.times { afund.(1_00) }
# the db server is shared with the running stack (its open transactions hold the snapshot xmin back);
# everything this script wrote has committed, so seal up to its newest record
done = C.select_value("SELECT COALESCE(max(txid)::text::bigint, 0) + 1 FROM ledger_audit_records").to_i
LedgerAudit.seal!(mode: AM, horizon: done)
Ledger.seal!(mode: AM)
base_ok, base_problems, base_stats = LedgerAudit.check(mode: AM)
recs = LedgerAuditRecord.where(mode: AM).order(:id).to_a[1, 4]   # not the seal's first/last row (FK from the seal)
def tamper(table, set, where)
  raw("ALTER TABLE #{table} DISABLE TRIGGER USER")
  raw("UPDATE #{table} SET #{set} WHERE #{where}")
ensure
  raw("ALTER TABLE #{table} ENABLE TRIGGER USER")
end

attack("ly-a00", "signed audit", "control: untouched history verifies (records, seals, ed25519 signatures from the vault, anchored heads)",
       "LedgerAudit.check ok") do |ev|
  ev[:stats] = base_stats
  ev[:problems] = base_problems.first(3)
  ev[:signer] = LedgerAuditSeal.last&.signer
  base_ok && LedgerBlock.where(mode: AM).where.not(audit_head: nil).exists?
end

attack("ly-a01", "signed audit", "rewrite an entry's reference in journal_entries (append-only trigger disabled)",
       "detected: entry no longer matches its signed record") do |ev|
  tamper("journal_entries", "reference = 'rewritten-by-insider'", "id = #{recs[0].journal_entry_id}")
  _, p, = LedgerAudit.check(mode: AM)
  ev[:problems] = p.first(3)
  p.any? { _1.include?("entry #{recs[0].journal_entry_id}") && _1.include?("no longer matches") }
end

attack("ly-a02", "signed audit", "change a posting amount AND recompute the unkeyed entry_hash so the Merkle check would pass",
       "detected: postings no longer match the signed lines digest (the MAC key is in the vault, not the DB)") do |ev|
  e = JournalEntry.find(recs[1].journal_entry_id)
  tamper("postings", "amount_minor = amount_minor + 100", "journal_entry_id = #{e.id}")
  tamper("journal_entries", "entry_hash = '#{e.reload.recomputed_hash}'", "id = #{e.id}")
  _, p, = LedgerAudit.check(mode: AM)
  ev[:problems] = p.first(4)
  p.any? { _1.include?("entry #{e.id}") }
end

attack("ly-a03", "signed audit", "forge the audit row too: rewrite a record's mac / delete a record",
       "detected: MAC invalid, the seal covers fewer records than it signed, the seal head no longer matches") do |ev|
  tamper("ledger_audit_records", "mac = repeat('0', 64)", "id = #{recs[2].id}")
  raw("ALTER TABLE ledger_audit_records DISABLE TRIGGER USER")
  raw("DELETE FROM ledger_audit_records WHERE id = #{recs[3].id}")
  raw("ALTER TABLE ledger_audit_records ENABLE TRIGGER USER")
  _, p, = LedgerAudit.check(mode: AM)
  ev[:problems] = p.first(5)
  j = p.join("\n")
  j.include?("MAC invalid") && j.match?(/covers \d+ records now, signed \d+/)
end

attack("ly-a04", "signed audit", "rewrite the signed seal itself (head) to match the forged history",
       "detected: signature invalid (ed25519, private key only in the vault); LedgerVerifier audit_chain false") do |ev|
  tamper("ledger_audit_seals", "head = repeat('1', 64)", "id = (SELECT max(id) FROM ledger_audit_seals)")
  _, p, = LedgerAudit.check(mode: AM)
  ev[:problems] = p.select { _1.include?("signature") }.first(2)
  ev[:verifier_audit_chain] = LedgerVerifier.call(mode: AM).checks[:audit_chain]
  ev[:problems].any? && ev[:verifier_audit_chain] == false
end

attack("ly-a05", "signed audit", "monitor: a new entry whose audit MAC is forged before sealing",
       "caught by the next monitor run (audit_record_invalid) -> money-out freeze") do |ev|
  afund.(2_00)
  r = LedgerAudit.check(mode: AM)   # noop, warm keys
  rec = LedgerAuditRecord.order(:id).last
  tamper("ledger_audit_records", "mac = repeat('a', 64)", "id = #{rec.id}")
  m = LedgerMonitor.run!(mode: AM, id_lag: 0.seconds)
  ev[:violations] = m[:violations].map { _1[:check] }
  ev[:frozen] = MoneyOutFreeze.active?(AM)
  ev[:violations].include?("audit_record_invalid") && ev[:frozen]
end

puts JSON.generate(database: C.current_database, ran_at: Time.current.utc.iso8601, attacks: ROWS)
