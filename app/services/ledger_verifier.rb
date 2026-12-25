# Full audit of the books. Run by ops ("Verify chain" button) and nightly.
# Finds: edited postings, edited entries, broken block links, unbalanced books,
# cached balances that drifted, and a safeguarding shortfall.
class LedgerVerifier
  Result = Data.define(:ok, :checks, :problems, :stats)

  def self.call(mode:) = new(mode).call

  def initialize(mode) = @mode = mode

  def call
    problems = []
    checks = {}
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    # 1. Entry hashes: recompute every sealed entry from its postings.
    entries = 0
    JournalEntry.where(mode: @mode).includes(:postings).find_each(batch_size: 2000) do |e|
      entries += 1
      problems << "entry #{e.id} (#{e.reference}) hash mismatch: postings were changed" if e.recomputed_hash != e.entry_hash
    end
    checks[:entry_hashes] = problems.empty?

    # 2. Blocks: merkle roots + chain links + block hashes.
    prev_hash = LedgerBlock::GENESIS
    blocks = LedgerBlock.where(mode: @mode).order(:height).to_a
    blocks.each do |b|
      hashes = JournalEntry.where(ledger_block_id: b.id).order(:id).pluck(:entry_hash)
      problems << "block #{b.height}: merkle root mismatch" if Ledger::Merkle.root(hashes) != b.merkle_root
      problems << "block #{b.height}: prev_hash does not link to block #{b.height - 1}" if b.prev_hash != prev_hash
      expect = Ledger.block_hash(height: b.height, mode: @mode, prev_hash: b.prev_hash, merkle_root: b.merkle_root,
                                 entries_count: b.entries_count, sealed_at: b.sealed_at, audit_head: b.try(:audit_head))
      problems << "block #{b.height}: block hash mismatch" if expect != b.block_hash
      prev_hash = b.block_hash
    end
    checks[:chain] = problems.none? { |p| p.start_with?("block") }

    # 3. Trial balance: total debits == total credits.
    sums = Posting.joins(:journal_entry).where(journal_entries: { mode: @mode }).group(:direction).sum(:amount_minor)
    balanced = sums.fetch("debit", 0) == sums.fetch("credit", 0)
    problems << "books unbalanced: #{sums}" unless balanced
    checks[:trial_balance] = balanced

    # 4. Cached balances == balances recomputed from postings.
    drift = Account.find_by_sql([<<~SQL, @mode])
      SELECT a.code, a.balance_minor,
             COALESCE(SUM(CASE WHEN (p.direction = 'debit') = (a.kind = 'asset') THEN p.amount_minor ELSE -p.amount_minor END), 0) AS computed
        FROM accounts a LEFT JOIN postings p ON p.account_id = a.id
       WHERE a.mode = ? AND a.track_balance
       GROUP BY a.id HAVING a.balance_minor <> COALESCE(SUM(CASE WHEN (p.direction = 'debit') = (a.kind = 'asset') THEN p.amount_minor ELSE -p.amount_minor END), 0)
    SQL
    drift.each { |a| problems << "#{a.code}: cached #{a.balance_minor} != computed #{a.computed}" }
    checks[:balances] = drift.empty?

    # 5. Safeguarding: money at the bank must cover everything we owe.
    trust = Account.find_by(code: "bank:trust:#{@mode}")&.balance_minor.to_i
    owed = Account.liabilities_minor(@mode)
    checks[:safeguarding] = trust >= owed
    problems << "safeguarding shortfall: bank #{trust} < owed #{owed}" unless checks[:safeguarding]

    # 6. Business records must point at real money movement (no "ghost" rows).
    ghosts = Transfer.where(mode: @mode, status: "completed", journal_entry_id: nil).count +
             Refund.joins(:payment_intent).where(payment_intents: { mode: @mode }, journal_entry_id: nil).count
    checks[:no_ghost_records] = ghosts.zero?
    problems << "#{ghosts} completed transfers/refunds without a journal entry" unless ghosts.zero?

    # 7. Instant settlement: nothing stuck "due", every settled payment has its entry. (W2)
    stuck = PaymentIntent.where(mode: @mode, settlement_state: "due").where("succeeded_at < ?", 2.minutes.ago).count
    unlinked = PaymentIntent.where(mode: @mode, settlement_state: "settled", settlement_entry_id: nil).count
    checks[:instant_settlement] = stuck.zero? && unlinked.zero?
    problems << "#{stuck} instant-settlement payments stuck for > 2 min" unless stuck.zero?
    problems << "#{unlinked} settled payments without a settlement entry" unless unlinked.zero?

    # 8. QasidChain: sealed blocks are anchored and the on-chain hash matches. (W2)
    #    nil = skipped (chain unreachable) - shown as "skipped", reason in stats.
    anchor = Chain::AnchorCheck.call(mode: @mode)
    checks[:chain_anchors] = anchor.status == "skipped" ? nil : anchor.status == "ok"
    problems.concat(anchor.problems)

    # W1: a settlement batch that is paying/paid/failed must point at its payout
    # (batch + payout are created atomically; a dangling one means that broke).
    orphan_batches = SettlementBatch.where(mode: @mode, status: %w[paying paid failed], bank_transfer_id: nil).count
    checks[:settlement_batches_linked] = orphan_batches.zero?
    problems << "#{orphan_batches} settlement batches without a bank transfer" unless orphan_batches.zero?

    # W3: every hot account's latest balance checkpoint must equal the re-summed
    # postings below its transaction horizon (it is append-only and deterministic).
    bad_cp = BalanceCheckpoint.mismatches(mode: @mode)
    checks[:balance_checkpoints] = bad_cp.empty?
    bad_cp.each { |c| problems << "#{c.code}: checkpoint #{c.id} says #{c.balance_minor}/#{c.postings_count} postings, postings say #{c.recomputed}/#{c.recount}" }

    # W4 (docs/upgrade/W4-features.md): multi-currency + the new holding accounts.
    w4_checks(problems, checks)

    # W8 bots: canary accounts must be untouched, or every hit acknowledged by ops (a hit = incident).
    canary_checks(problems, checks)

    # W8 layers: write-ahead signed audit chain (LedgerAudit) - every entry since the audit start has
    # a record whose MAC matches the entry as it is now, seals link + verify, anchored heads match.
    audit_ok, audit_problems, audit_stats = LayersSchema.ready? ? LedgerAudit.check(mode: @mode) : [nil, [], { status: "schema not migrated" }]
    checks[:audit_chain] = audit_ok
    problems.concat(audit_problems)

    unsealed = JournalEntry.where(mode: @mode, ledger_block_id: nil).count
    Result.new(ok: problems.empty?, checks:, problems:,
      stats: { entries:, blocks: blocks.size, unsealed:, trust_minor: trust, owed_minor: owed, chain_anchors: anchor.stats.merge(status: anchor.status), audit_chain: audit_stats,
               ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round })
  end

  # Each currency balances on its own (Rs and $ never offset each other), foreign
  # currency money we owe is covered by the trust account in THAT currency, and every
  # W4 holding account equals the business rows it stands for.
  def w4_checks(problems, checks)
    per_ccy = Posting.joins(:journal_entry, :account).where(journal_entries: { mode: @mode })
                     .group("accounts.currency", :direction).sum(:amount_minor)
    unbalanced = per_ccy.keys.map(&:first).uniq.reject { |c| per_ccy.fetch([c, "debit"], 0) == per_ccy.fetch([c, "credit"], 0) }
    unbalanced.each { |c| problems << "#{c} postings unbalanced: Dr #{per_ccy.fetch([c, 'debit'], 0)} Cr #{per_ccy.fetch([c, 'credit'], 0)}" }
    checks[:trial_balance_per_currency] = unbalanced.empty?

    short = (Books::CURRENCIES - ["PKR"]).filter_map do |c|
      trust = Account.find_by(code: "bank:trust:#{@mode}:#{c}")&.balance_minor.to_i
      owed = Books.liabilities(@mode, c)
      "#{c} safeguarding shortfall: bank #{trust} < owed #{owed}" if trust < owed
    end
    problems.concat(short)
    checks[:safeguarding_fx] = short.empty?

    holds = { auth_holds: ["gateway:auth_holds:#{@mode}", PaymentIntent.where(mode: @mode, status: "requires_capture").sum(:amount_capturable_minor)],
              dispute_holds: ["disputes:holds:#{@mode}", Dispute.where(mode: @mode, status: %w[needs_response under_review]).sum(:amount_minor)] }
    holds.each do |name, (code, expected)|
      acct = Account.find_by(code:)
      actual = acct ? acct.balance_from_all_postings : 0
      checks[name] = actual == expected
      problems << "#{code}: ledger #{actual} != open business rows #{expected}" unless checks[name]
    end

    unlinked = FxQuote.where(mode: @mode, status: "used", journal_entry_id: nil).count +
               ConnectTransfer.where(mode: @mode, journal_entry_id: nil).count
    checks[:w4_records_linked] = unlinked.zero?
    problems << "#{unlinked} used FX quotes / connect transfers without a journal entry" unless unlinked.zero?
  end

  # W8 bots: also callable alone (red-team oracle) - LedgerVerifier.new("test").canary_checks([], {})
  def canary_checks(problems, checks)
    canary_ids = CanaryAccount.joins(:account).where(accounts: { mode: @mode }).pluck(:account_id)
    return checks if canary_ids.empty?
    posted = Posting.where(account_id: canary_ids).count
    hits = CanaryHit.where(account_id: canary_ids)
    open_hits = hits.unacknowledged.count
    checks[:canary_accounts] = posted == hits.count && open_hits.zero?
    problems << "canary accounts: #{posted} postings but #{hits.count} recorded hits (trigger bypassed?)" if posted != hits.count
    problems << "canary accounts: #{open_hits} unacknowledged postings - investigate (CanaryHit#acknowledge!)" if open_hits.positive?
    checks
  end
end
