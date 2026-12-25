# Balance checkpoint of a HOT ledger account (W3). See the migration
# CreateBalanceCheckpoints for why the boundary is a transaction-id horizon.
#
#   BalanceCheckpoint.capture!(account_ids)   # job: cut new checkpoints (one statement)
#   BalanceCheckpoint.balance_of(account)     # checkpoint + tail, one query
#
# Append-only (DB trigger + INSERT-only grant). LedgerVerifier re-sums every
# account's latest checkpoint from the postings and compares.
class BalanceCheckpoint < ApplicationRecord
  belongs_to :account
  self.ignored_columns += ["txid_horizon"]   # xid8: only ever used inside SQL
  def readonly? = persisted?

  # Signed "normal balance" of a posting for an account of kind k.
  DELTA_SQL = "CASE WHEN (p.direction = 'debit') = (a.kind = 'asset') THEN p.amount_minor ELSE -p.amount_minor END"

  # Cut a checkpoint for each account that has postings after its last one.
  # One INSERT ... SELECT = one snapshot, so the horizon and the sums agree exactly.
  # Returns the number of checkpoints written.
  def self.capture!(account_ids, min_new_postings: 1)
    ids = Array(account_ids).map { Integer(_1) }
    return 0 if ids.empty?
    # a write: must never be answered from the query cache (same SQL text twice)
    uncached { connection.exec_query(sanitize_sql_array([<<~SQL, ids, min_new_postings]), "BalanceCheckpoint capture").rows.size }
      INSERT INTO balance_checkpoints (account_id, txid_horizon, balance_minor, postings_count, created_at)
      SELECT a.id, h.horizon,
             COALESCE(prev.balance_minor, 0) + COALESCE(SUM(#{DELTA_SQL}), 0),
             COALESCE(prev.postings_count, 0) + COUNT(p.id),
             clock_timestamp()
        FROM accounts a
       CROSS JOIN (SELECT pg_snapshot_xmin(pg_current_snapshot()) AS horizon) h
        LEFT JOIN LATERAL (SELECT c.balance_minor, c.postings_count, c.txid_horizon FROM balance_checkpoints c
                            WHERE c.account_id = a.id ORDER BY c.txid_horizon DESC LIMIT 1) prev ON true
        LEFT JOIN postings p ON p.account_id = a.id
                            AND p.txid >= COALESCE(prev.txid_horizon, '0'::xid8) AND p.txid < h.horizon
       WHERE a.id IN (?)
       GROUP BY a.id, h.horizon, prev.balance_minor, prev.postings_count
      HAVING COUNT(p.id) >= ?
      ON CONFLICT (account_id, txid_horizon) DO NOTHING
      RETURNING id
    SQL
  end

  # Current balance of hot accounts: latest checkpoint + postings after its horizon
  # (including the caller's own uncommitted postings, as the full SUM did).
  # One query for any number of accounts -> { account_id => balance }.
  def self.balances_of(accounts)
    accounts = Array(accounts)
    return {} if accounts.empty?
    # uncached: a balance used for a money decision must never come from the query cache
    rows = uncached { connection.select_rows(sanitize_sql_array([<<~SQL, accounts.map(&:id)]), "BalanceCheckpoint balances") }
      SELECT a.id, COALESCE(c.balance_minor, 0) + COALESCE(SUM(#{DELTA_SQL}), 0)
        FROM accounts a
        LEFT JOIN LATERAL (SELECT balance_minor, txid_horizon FROM balance_checkpoints
                            WHERE account_id = a.id ORDER BY txid_horizon DESC LIMIT 1) c ON true
        LEFT JOIN postings p ON p.account_id = a.id AND p.txid >= COALESCE(c.txid_horizon, '0'::xid8)
       WHERE a.id IN (?)
       GROUP BY a.id, c.balance_minor
    SQL
    rows.to_h { |id, bal| [Integer(id), Integer(bal)] }
  end

  def self.balance_of(account) = balances_of([account]).fetch(account.id)

  # Verifier: re-sum each account's LATEST checkpoint from scratch. Returns mismatches.
  def self.mismatches(mode:)
    find_by_sql([<<~SQL, mode])
      SELECT a.code, c.id, c.balance_minor, c.postings_count,
             COALESCE(SUM(#{DELTA_SQL}), 0) AS recomputed, COUNT(p.id) AS recount
        FROM accounts a
        JOIN LATERAL (SELECT * FROM balance_checkpoints c WHERE c.account_id = a.id ORDER BY c.txid_horizon DESC LIMIT 1) c ON true
        LEFT JOIN postings p ON p.account_id = a.id AND p.txid < c.txid_horizon
       WHERE a.mode = ?
       GROUP BY a.code, c.id, c.balance_minor, c.postings_count
      HAVING c.balance_minor <> COALESCE(SUM(#{DELTA_SQL}), 0) OR c.postings_count <> COUNT(p.id)
    SQL
  end
end
