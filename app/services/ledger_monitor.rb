# W8 layers: continuous ledger-invariant monitor (docs/upgrade/W8-parts/layers-controls.md).
#
# LedgerVerifier re-checks the whole history (~1 min on the 790k-entry sandbox book). This runs
# every 10 s (FinancialOpsJob "ledger_monitor") and only looks at what is NEW since its watermark,
# so its cost does not grow with history:
#
#   new entries      = audit records whose transaction finished since the last run (txid horizon,
#                      like BalanceCheckpoint - commit order safe) UNION entries by id since the last
#                      run that are older than ID_LAG (catches entries written around the app)
#   balanced         every new entry has >= 2 postings and balances per currency
#   coverage         every new entry has its signed audit record; every new record's MAC matches
#   no negatives     every account a new entry touched (cached or hot: checkpoint + tail) >= 0 unless allow_negative
#   safeguarding     bank:trust >= owed, per currency (PKR + each FX book)
#   checkpoints      every new hot-account checkpoint = previous checkpoint + postings between horizons
#   duplicates       no (mode, reference) twice among new entries
#   canaries         a canary posting nobody acknowledged within CANARY_GRACE (the canary sweep pages at once)
#   audit seals      every new seal links, covers its records exactly, and its vault signature verifies
#
# Any violation -> OpsAlert + AuditLog + structured event + MoneyOutFreeze.engage! for that book
# (all money out stops until two different ops users clear it). An unsigned audit tail (vault
# down) only alerts: the integrity is intact, the evidence is just late.
module LedgerMonitor
  ID_LAG = 30.seconds
  CANARY_GRACE = 10.minutes
  UNSIGNED_ALERT = 2.minutes
  MAX_NEW = 100_000
  module_function

  def run_all! = Account::MODES.sum { |m| run!(mode: m).fetch(:violations).size }

  # horizon: (tests) txid bound for "finished" records; default = snapshot xmin.
  def run!(mode:, horizon: nil, freeze: true, id_lag: ID_LAG)
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    result = ActiveRecord::Base.uncached do
      ActiveRecord::Base.transaction do
        ActiveRecord::Base.connection.execute(ActiveRecord::Base.sanitize_sql_array(["SELECT pg_advisory_xact_lock(hashtext(?))::text", "ledger-monitor-#{mode}"]))
        st = state(mode)
        hz = horizon || LedgerAudit.horizon
        violations = []
        stats = {}
        if st["runs"].to_i.zero? && st["audit_txid"].nil?   # first run: start watching from now (history = LedgerVerifier's job)
          save_state(mode, audit_txid: hz, entry_id: JournalEntry.where(mode:).maximum(:id).to_i, checkpoint_id: BalanceCheckpoint.maximum(:id).to_i,
                     seal_seq: LedgerAuditSeal.where(mode:).maximum(:seq).to_i, ms: 0, ok: true, result: { note: "initialised" })
          next { mode:, ok: true, violations: [], stats: { new_entries: 0, initialised: true }, ms: 0 }
        end
        lo = st["audit_txid"] || hz
        rec_ids = lo < hz ? LedgerAuditRecord.where(mode:).where("txid >= ?::text::xid8 AND txid < ?::text::xid8", lo.to_s, hz.to_s).limit(MAX_NEW).pluck(:journal_entry_id) : []
        id_hi = JournalEntry.where(mode:).where("id > ?", st["entry_id"]).where("created_at < ?", id_lag.ago).maximum(:id) || st["entry_id"]
        id_ids = id_hi > st["entry_id"] ? JournalEntry.where(mode:).where(id: (st["entry_id"] + 1)..id_hi).limit(MAX_NEW).pluck(:id) : []
        ids = (rec_ids | id_ids)
        stats[:new_entries] = ids.size

        check_entries(mode, ids, id_ids, violations, stats) if ids.any?
        check_safeguarding(mode, violations)
        cp_hi = check_checkpoints(mode, st["checkpoint_id"], violations, stats)
        check_canaries(mode, violations)
        seal_hi = check_seals(mode, st["seal_seq"], violations, stats)
        check_unsigned_tail(mode, stats)

        ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000).round
        violations.each { |v| raise_violation!(mode, v, freeze:) }
        save_state(mode, audit_txid: hz, entry_id: id_hi, checkpoint_id: cp_hi, seal_seq: seal_hi, ms:, ok: violations.empty?,
                   result: { stats:, violations: violations.map { _1.slice(:check, :reason) }.first(20) })
        { mode:, ok: violations.empty?, violations:, stats:, ms: }
      end
    end
    Rails.logger.info("[ledger-monitor] #{mode} ok=#{result[:ok]} new=#{result[:stats][:new_entries]} #{result[:ms]}ms")
    result
  end

  # ---------------------------------------------------------------- checks
  def check_entries(mode, ids, id_scanned, violations, stats)
    rows = Posting.where(journal_entry_id: ids).pluck(:journal_entry_id, :account_id, :direction, :amount_minor, :currency)
    by_entry = rows.group_by(&:first)
    bad = ids.filter_map do |eid|
      ls = by_entry[eid] || []
      sums = Hash.new(0)
      ls.each { |_, _, d, amt, cur| sums[cur] += d == "debit" ? amt : -amt }
      "entry #{eid}: #{ls.size} postings, per-currency Dr-Cr #{sums.reject { _2.zero? }}" if ls.size < 2 || sums.values.any?(&:nonzero?)
    end
    violations << { check: "unbalanced_entry", reason: "#{bad.size} new entries do not balance per currency", details: bad.first(10) } if bad.any?

    # coverage + MAC of the new records (the full re-check of old ones is the verifier's job)
    if (start = LedgerAuditRecord.where(mode:, backfilled: false).minimum(:journal_entry_id))
      due = id_scanned.select { _1 >= start }
      audited = LedgerAuditRecord.where(journal_entry_id: due).pluck(:journal_entry_id)
      missing = due - audited
      violations << { check: "unaudited_entry", reason: "#{missing.size} entries have no signed audit record (written around Ledger.post!?)", details: missing.first(10) } if missing.any?
      problems = LedgerAudit.verify_records(LedgerAuditRecord.where(journal_entry_id: ids), limit_problems: 10)
      violations << { check: "audit_record_invalid", reason: "#{problems.size} audit records do not verify", details: problems } if problems.any?
    end

    dups = JournalEntry.where(mode:, reference: JournalEntry.where(id: ids).select(:reference)).group(:reference).having("count(*) > 1").count
    violations << { check: "duplicate_reference", reason: "#{dups.size} references posted more than once", details: dups.first(10).to_h } if dups.any?

    accts = Account.where(id: rows.map { _1[1] }.uniq, allow_negative: false).to_a
    neg = accts.select(&:track_balance).select { _1.balance_minor.negative? }.map { [_1.code, _1.balance_minor] }
    hot = accts.reject(&:track_balance)
    neg += BalanceCheckpoint.balances_of(hot).select { |_, b| b.negative? }.map { |id, b| [hot.find { _1.id == id }.code, b] } if hot.any?
    violations << { check: "negative_balance", reason: "#{neg.size} accounts below zero", details: neg.first(10) } if neg.any?
    stats[:accounts_checked] = accts.size
  end

  def check_safeguarding(mode, violations)
    Books::CURRENCIES.each do |cur|
      code = cur == "PKR" ? "bank:trust:#{mode}" : "bank:trust:#{mode}:#{cur}"
      trust = Account.where(code:).pick(:balance_minor).to_i
      owed = Books.liabilities(mode, cur)
      next if trust >= owed
      violations << { check: "safeguarding", reason: "#{cur} trust #{trust} < owed #{owed}", details: { currency: cur, trust:, owed:, short: owed - trust } }
    end
  end

  def check_checkpoints(mode, after_id, violations, stats)
    rows = BalanceCheckpoint.connection.select_rows(BalanceCheckpoint.sanitize_sql_array([<<~SQL, after_id, mode]))
      SELECT c.id, a.code, c.balance_minor, c.postings_count,
             COALESCE(prev.balance_minor, 0) + COALESCE(SUM(#{BalanceCheckpoint::DELTA_SQL}), 0), COALESCE(prev.postings_count, 0) + COUNT(p.id)
        FROM balance_checkpoints c JOIN accounts a ON a.id = c.account_id
        LEFT JOIN LATERAL (SELECT b.balance_minor, b.postings_count, b.txid_horizon FROM balance_checkpoints b
                            WHERE b.account_id = c.account_id AND b.txid_horizon < c.txid_horizon ORDER BY b.txid_horizon DESC LIMIT 1) prev ON true
        LEFT JOIN postings p ON p.account_id = c.account_id AND p.txid >= COALESCE(prev.txid_horizon, '0'::xid8) AND p.txid < c.txid_horizon
       WHERE c.id > ? AND a.mode = ?
       GROUP BY c.id, a.code, c.balance_minor, c.postings_count, prev.balance_minor, prev.postings_count
    SQL
    stats[:checkpoints_checked] = rows.size
    bad = rows.reject { |_, _, bal, cnt, eb, ec| bal.to_i == eb.to_i && cnt.to_i == ec.to_i }
    violations << { check: "checkpoint_drift", reason: "#{bad.size} hot-account checkpoints disagree with their postings",
                    details: bad.first(10).map { |id, code, bal, cnt, eb, ec| { id:, code:, says: [bal, cnt], postings: [eb, ec] } } } if bad.any?
    [after_id, *rows.map { _1[0].to_i }].max
  end

  def check_canaries(mode, violations)
    ids = CanaryAccount.joins(:account).where(accounts: { mode: }).pluck(:account_id)
    return if ids.empty?
    late = CanaryHit.where(account_id: ids).unacknowledged.where("canary_hits.created_at < ?", CANARY_GRACE.ago).count
    violations << { check: "canary_posting", reason: "#{late} canary postings unacknowledged for > #{CANARY_GRACE.inspect}", details: { hits: late } } if late.positive?
  end

  def check_seals(mode, after_seq, violations, stats)
    newest = LedgerAuditSeal.where(mode:).maximum(:seq).to_i
    return after_seq if newest <= after_seq
    problems = LedgerAudit.verify_seals(mode:, after_seq:, limit_problems: 10)
    stats[:seals_checked] = newest - after_seq
    violations << { check: "audit_chain", reason: "audit chain broken: #{problems.first}", details: problems } if problems.any?
    newest
  end

  def check_unsigned_tail(mode, stats)
    last = LedgerAuditSeal.where(mode:).maximum(:txid_to)
    scope = LedgerAuditRecord.where(mode:).where("created_at < ?", UNSIGNED_ALERT.ago)
    scope = scope.where("txid >= ?::text::xid8", last.to_s) if last
    n = scope.count
    stats[:unsigned_old] = n
    OpsAlerts.raise!("ledger_audit_unsigned", key: mode, severity: "medium", message: "#{n} #{mode} audit records older than #{UNSIGNED_ALERT.inspect} are not signed yet (vault or seal job down?)") if n.positive?
  end

  # ---------------------------------------------------------------- effects
  def raise_violation!(mode, v, freeze: true)
    OpsAlerts.raise!("ledger_invariant", key: "#{mode}:#{v[:check]}", severity: "critical", message: "#{mode}: #{v[:check]} - #{v[:reason]}")
    AuditLog.record!("ledger.invariant_violation", subject: "#{mode}:#{v[:check]}", user: nil, reason: v[:reason], details: v[:details])
    StructuredEvents.emit("ledger.invariant_violation", mode:, check: v[:check])
    MoneyOutFreeze.engage!(mode:, check: v[:check], reason: v[:reason], details: v[:details]) if freeze && freeze_enabled?
  end

  def freeze_enabled? = ENV.fetch("LEDGER_MONITOR_FREEZE", "1") != "0"

  def state(mode)
    ActiveRecord::Base.connection.exec_insert(ActiveRecord::Base.sanitize_sql_array(["INSERT INTO ledger_monitor_states (mode) VALUES (?) ON CONFLICT DO NOTHING", mode]))
    ActiveRecord::Base.connection.select_all(ActiveRecord::Base.sanitize_sql_array(["SELECT * FROM ledger_monitor_states WHERE mode = ?", mode])).first
                      .then { |r| r.merge("entry_id" => r["entry_id"].to_i, "checkpoint_id" => r["checkpoint_id"].to_i, "seal_seq" => r["seal_seq"].to_i,
                                          "audit_txid" => r["audit_txid"]&.to_i) }
  end

  def save_state(mode, audit_txid:, entry_id:, checkpoint_id:, seal_seq:, ms:, ok:, result:)
    ActiveRecord::Base.connection.exec_update(ActiveRecord::Base.sanitize_sql_array([<<~SQL, audit_txid, entry_id, checkpoint_id, seal_seq, ms, ok, result.to_json, mode]))
      UPDATE ledger_monitor_states SET audit_txid = ?, entry_id = ?, checkpoint_id = ?, seal_seq = ?, last_ms = ?, last_ok = ?,
             last_result = ?::jsonb, runs = runs + 1, last_run_at = now(), updated_at = now() WHERE mode = ?
    SQL
  end

  def status(mode) = state(mode).merge("frozen" => MoneyOutFreeze.active?(mode))
end
