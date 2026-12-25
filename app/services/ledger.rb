# Ledger.post! is the ONLY way money moves in QasidPay.
#
#   Ledger.post!(kind: "transfer", mode: "live", reference: "transfer:tr_123",
#                lines: [Ledger.debit(alice_wallet, 500_00), Ledger.credit(bob_wallet, 500_00)])
#
# Guarantees (each one is also enforced by the database as a second line of defence):
#   balanced      sum(debits) == sum(credits)          -> deferred trigger
#   no overdraft  balance never below 0 (unless allowed) -> CHECK constraint
#   exactly once  (mode, reference) is unique           -> UNIQUE index
#   no lost update / no race: accounts are locked with SELECT ... FOR UPDATE
#   no deadlock:  locks are always taken in ascending account id order
#   tamper-evident: entry_hash = sha256(canonical entry), later sealed into blocks
module Ledger
  class Error < StandardError; end
  class InsufficientFunds < Error; end
  class Unbalanced < Error; end
  class DuplicateReference < Error; end

  Line = Data.define(:account, :direction, :amount)
  def self.debit(account, amount)  = Line.new(account:, direction: "debit", amount: Integer(amount))
  def self.credit(account, amount) = Line.new(account:, direction: "credit", amount: Integer(amount))

  def self.post!(kind:, mode:, reference:, lines:, description: nil, metadata: {})
    validate!(mode, lines)

    JournalEntry.transaction(requires_new: true) do   # savepoint when called inside a bigger transaction
      # 1) Lock every balance-tracked account we touch, in id order.
      ids = lines.map { |l| l.account.id }.uniq.sort
      locked = Account.where(id: ids, track_balance: true).order(:id).lock("FOR UPDATE").index_by(&:id)

      # 2) Work out the new balances and refuse overdrafts BEFORE writing anything.
      deltas = Hash.new(0)
      lines.each do |l|
        acc = locked[l.account.id] or next
        deltas[acc.id] += acc.delta_for(l.direction, l.amount)
      end
      deltas.each do |id, delta|
        acc = locked[id]
        if !acc.allow_negative && acc.balance_minor + delta < 0
          raise InsufficientFunds, "#{acc.code} has #{acc.balance_minor}, needs #{-delta}"
        end
      end

      # 2b) HOT accounts (track_balance = false, e.g. a big merchant's pending balance).
      #     Credits only ever INCREASE them -> no lock, no wait: thousands can land in parallel.
      #     A DEBIT could overdraw -> serialize debits with a per-account advisory lock and
      #     check the real balance (sum of postings) under that lock.
      hot = lines.reject { |l| l.account.track_balance || l.account.allow_negative }
      hot.group_by { |l| l.account }.sort_by { |a, _| a.id }.each do |acc, ls|
        delta = ls.sum { |l| acc.delta_for(l.direction, l.amount) }
        next unless delta.negative?
        Account.connection.execute(Account.sanitize_sql_array(["SELECT pg_advisory_xact_lock(?, 0)::text", acc.id]))
        have = acc.current_balance_minor
        raise InsufficientFunds, "#{acc.code} has #{have}, needs #{-delta}" if have + delta < 0
      end

      # 3) Write the immutable entry + its lines.
      now = Time.current.round(6)
      hash_lines = lines.map { |l| [l.account.id, l.direction, l.amount, l.account.currency] }   # real currency per line
      entry = JournalEntry.create!(
        kind:, mode:, reference:, description:, metadata:, created_at: now,
        entry_hash: JournalEntry.compute_hash(kind:, mode:, reference:, created_at: now, lines: hash_lines))
      Posting.insert_all!(lines.map { |l|
        { journal_entry_id: entry.id, account_id: l.account.id, direction: l.direction,
          amount_minor: l.amount, currency: l.account.currency, created_at: now }
      })
      # W8 layers: write-ahead signed audit record, same transaction (LedgerAudit; MAC key cached, no round trip to the vault)
      LedgerAudit.record!(entry, hash_lines) if LayersSchema.ready?

      # 4) Apply the deltas to the cached balances (atomic increments), all accounts in
      #    ONE statement (W3: one round trip instead of one per account). The rows are
      #    already locked above, in id order, so this cannot deadlock.
      changed = deltas.reject { |_, d| d.zero? }.sort
      if changed.any?
        Account.connection.exec_update(Account.sanitize_sql_array([<<~SQL, now, changed.map(&:first), changed.map(&:last)]), "Ledger balances")
          UPDATE accounts SET balance_minor = accounts.balance_minor + d.delta, updated_at = ?
            FROM unnest(ARRAY[?]::bigint[], ARRAY[?]::bigint[]) AS d(id, delta)
           WHERE accounts.id = d.id
        SQL
      end
      # W6: structured event after commit (Rails.event); totals per currency, no PII.
      StructuredEvents.emit("ledger.entry_posted", entry_id: entry.id, kind:, mode:, reference:,
                            debits: lines.select { _1.direction == "debit" }.group_by { _1.account.currency }.transform_values { |ls| ls.sum(&:amount) })
      entry
    end
  rescue ActiveRecord::RecordNotUnique => e
    raise DuplicateReference, "#{mode}/#{reference} already posted" if e.message.include?("journal_entries")
    raise
  end

  def self.validate!(mode, lines)
    raise Unbalanced, "need at least 2 lines" if lines.size < 2
    raise Unbalanced, "amounts must be positive integers" unless lines.all? { |l| l.amount.is_a?(Integer) && l.amount.positive? }
    raise Unbalanced, "mixed modes" unless lines.all? { |l| l.account.mode == mode }
    # Double entry balances PER CURRENCY: an FX conversion is two balanced legs
    # (e.g. Dr wallet PKR / Cr fx PKR and Dr fx USD / Cr wallet USD), never PKR against USD.
    lines.group_by { |l| l.account.currency }.each do |cur, ls|
      debits  = ls.select { |l| l.direction == "debit" }.sum(&:amount)
      credits = ls.select { |l| l.direction == "credit" }.sum(&:amount)
      raise Unbalanced, "#{cur}: debits #{debits} != credits #{credits}" unless debits == credits
    end
  end
  private_class_method :validate!

  def self.balance_of(account) = account.reload.current_balance_minor

  # ------------------------------------------------------------------ blocks
  module Merkle
    module_function

    def h(s) = OpenSSL::Digest::SHA256.hexdigest(s)

    def root(hashes)
      return LedgerBlock::GENESIS if hashes.empty?
      level = hashes.dup
      while level.size > 1
        level << level.last if level.size.odd?          # duplicate last (Bitcoin style)
        level = level.each_slice(2).map { |a, b| h(a + b) }
      end
      level.first
    end

    # Inclusion proof: the sibling hashes from leaf to root.
    def proof(hashes, index)
      path = []
      level = hashes.dup
      while level.size > 1
        level << level.last if level.size.odd?
        sib = index.even? ? index + 1 : index - 1
        path << { hash: level[sib], side: index.even? ? "right" : "left" }
        level = level.each_slice(2).map { |a, b| h(a + b) }
        index /= 2
      end
      path
    end

    def verify_proof(leaf, path, root)
      path.reduce(leaf) { |acc, s| s[:side] == "right" ? h(acc + s[:hash]) : h(s[:hash] + acc) } == root
    end
  end

  # W8 layers: blocks sealed after the audit layer also commit to the signed audit-chain head
  # ("<seq>:<head>", LedgerAudit) - anchored on QasidChain with the block hash. Older blocks: nil.
  def self.block_hash(height:, mode:, prev_hash:, merkle_root:, entries_count:, sealed_at:, audit_head: nil)
    parts = [height, mode, prev_hash, merkle_root, entries_count, sealed_at.utc.iso8601(6)]
    parts << "audit:#{audit_head}" if audit_head
    Merkle.h(parts.join("|"))
  end

  # Group all unsealed entries into the next block. One sealer at a time
  # (advisory lock), so heights form a single straight chain.
  def self.seal!(mode:, max_entries: 20_000)
    JournalEntry.transaction do
      JournalEntry.connection.execute(
        ActiveRecord::Base.sanitize_sql_array(["SELECT pg_advisory_xact_lock(hashtext(?))::text", "ledger-sealer-#{mode}"]))
      rows = JournalEntry.where(mode:, ledger_block_id: nil).order(:id).limit(max_entries).pluck(:id, :entry_hash)
      return nil if rows.empty?

      prev = LedgerBlock.where(mode:).order(height: :desc).first
      height = (prev&.height || 0) + 1
      prev_hash = prev&.block_hash || LedgerBlock::GENESIS
      root = Merkle.root(rows.map(&:last))
      sealed_at = Time.current.round(6)
      audit = (LedgerAuditSeal.where(mode:).order(seq: :desc).first if LayersSchema.ready?)   # W8 layers: newest signed audit-chain head
      block = LedgerBlock.create!(
        height:, mode:, prev_hash:, merkle_root: root, entries_count: rows.size,
        first_entry_id: rows.first[0], last_entry_id: rows.last[0], sealed_at:,
        **(LayersSchema.ready? ? { audit_seal_id: audit&.id, audit_head: audit&.anchor_label } : {}),
        block_hash: block_hash(height:, mode:, prev_hash:, merkle_root: root, entries_count: rows.size, sealed_at:, audit_head: audit&.anchor_label))
      JournalEntry.where(id: rows.map(&:first)).update_all(ledger_block_id: block.id)
      block
    end
  end

  # Receipt proof: lets anyone holding the block hash check that an entry is in it.
  def self.receipt_for(entry)
    return nil unless entry.ledger_block
    hashes = JournalEntry.where(ledger_block_id: entry.ledger_block_id).order(:id).pluck(:id, :entry_hash)
    idx = hashes.index { |id, _| id == entry.id }
    { entry_id: entry.id, entry_hash: entry.entry_hash, block_height: entry.ledger_block.height,
      block_hash: entry.ledger_block.block_hash, merkle_root: entry.ledger_block.merkle_root,
      proof: Merkle.proof(hashes.map(&:last), idx) }
  end
end
