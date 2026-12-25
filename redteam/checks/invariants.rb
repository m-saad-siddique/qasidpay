# W8: ground-truth money invariants, run inside web after EVERY red-team suite.
#   docker compose exec -T -e RT_SINCE=<iso time> web sh -c 'cat > /tmp/i.rb && bin/rails runner /tmp/i.rb' < redteam/checks/invariants.rb
# Prints ONE JSON line (always, even when a check fails or times out):
#   * LedgerVerifier test + live (global: trial balance per currency, balances, safeguarding, chain, audit chain ...)
#   * incremental extras over what the suite could have written (entries since RT_SINCE, set by bin/redteam
#     to the suite start minus 5 min): unbalanced entries per currency, duplicate references, negative wallets.
# Why incremental: a full GROUP BY over every posting outgrew the runtime role's statement_timeout as the
# sandbox book grew (W8-bots saw empty invariants files). The verifier's global checks still cover history,
# and duplicate references are impossible by the unique index (mode, reference), which is asserted to exist.
since = (Time.iso8601(ENV["RT_SINCE"]) rescue 6.hours.ago)
out = { at: Time.current.iso8601, since: since.iso8601 }
errors = {}
%w[test live].each do |mode|
  r = LedgerVerifier.call(mode:)
  out[mode] = { ok: r.ok, checks: r.checks, problems: r.problems.first(20) }
rescue => e
  errors[mode] = "#{e.class}: #{e.message[0, 200]}"
  out[mode] = { ok: false, error: errors[mode] }
end
conn = ActiveRecord::Base.connection
q = ->(name, sql) do
  out[name] = conn.select_value(sql.include?(":since") ? ActiveRecord::Base.sanitize_sql_array([sql, { since: }]) : sql).to_i
rescue => e
  errors[name] = "#{e.class}: #{e.message[0, 200]}"
  out[name] = nil
end
q.(:unbalanced_entries, <<~SQL)
  SELECT count(*) FROM (SELECT p.journal_entry_id FROM postings p
    WHERE p.journal_entry_id >= (SELECT COALESCE(min(id), 0) FROM journal_entries WHERE created_at >= :since)
    GROUP BY p.journal_entry_id, p.currency
    HAVING sum(CASE p.direction WHEN 'debit' THEN p.amount_minor ELSE -p.amount_minor END) <> 0) u
SQL
q.(:duplicate_references, <<~SQL)
  SELECT count(*) FROM (SELECT mode, reference FROM journal_entries WHERE created_at >= :since GROUP BY mode, reference HAVING count(*) > 1) d
SQL
q.(:negative_wallets, "SELECT count(*) FROM accounts WHERE code LIKE 'wallet:%' AND track_balance AND balance_minor < 0")
out[:unique_reference_index] = conn.select_value("SELECT count(*) FROM pg_indexes WHERE indexname = 'index_journal_entries_on_mode_and_reference' AND indexdef LIKE 'CREATE UNIQUE%'").to_i == 1
out[:errors] = errors unless errors.empty?
out[:ok] = errors.empty? && out["test"][:ok] && out["live"][:ok] && out[:unique_reference_index] &&
           [out[:duplicate_references], out[:negative_wallets], out[:unbalanced_entries]].all? { _1&.zero? }
puts JSON.generate(out)
