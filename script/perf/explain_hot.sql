-- W3: EXPLAIN (ANALYZE, BUFFERS) of the 5 hottest statements (pg_stat_statements on the
-- benchmark load), BEFORE (old query text / old index set) and AFTER (W3).
--   docker compose exec -T db psql -X -U qasidpay -d qasidpay_production < script/perf/explain_hot.sql > docs/evidence/W3-explain-hot.txt
-- Everything runs inside BEGIN ... ROLLBACK: nothing is written.
\pset pager off
SELECT u.id AS sender, w.id AS w1, (SELECT id FROM accounts WHERE code LIKE 'wallet:%:test' AND id <> w.id ORDER BY id LIMIT 1) AS w2
  FROM users u JOIN accounts w ON w.code = 'wallet:' || u.id || ':test'
 WHERE u.email_address = 'bench7@bench.test' \gset
SELECT id AS hot FROM accounts WHERE track_balance = false AND code LIKE 'merchant:%:pending:test' ORDER BY id LIMIT 1 \gset
SELECT count(*) AS hot_postings FROM postings WHERE account_id = :hot \gset
\echo hot account :hot has :hot_postings postings

\echo
\echo ==================== 1. hot-account balance (instant settlement debit, ops tiles)
\echo ---- BEFORE: SUM over the account's whole history
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT SUM(amount_minor), direction FROM postings WHERE account_id = :hot GROUP BY direction;
\echo ---- AFTER: latest checkpoint + tail since its transaction horizon (BalanceCheckpoint.balances_of)
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT a.id, COALESCE(c.balance_minor, 0) + COALESCE(SUM(CASE WHEN (p.direction = 'debit') = (a.kind = 'asset') THEN p.amount_minor ELSE -p.amount_minor END), 0)
  FROM accounts a
  LEFT JOIN LATERAL (SELECT balance_minor, txid_horizon FROM balance_checkpoints WHERE account_id = a.id ORDER BY txid_horizon DESC LIMIT 1) c ON true
  LEFT JOIN postings p ON p.account_id = a.id AND p.txid >= COALESCE(c.txid_horizon, '0'::xid8)
 WHERE a.id IN (:hot) GROUP BY a.id, c.balance_minor;

\echo
\echo ==================== 2. AML risk rules (velocity + structuring) per transfer
BEGIN;
DROP INDEX index_transfers_sender_recent;
CREATE INDEX index_transfers_on_sender_id_and_created_at ON transfers (sender_id, created_at);
CREATE INDEX index_transfers_on_sender_id ON transfers (sender_id);
ANALYZE transfers;
\echo ---- BEFORE: two queries, plain (sender_id, created_at) index -> heap visits for status/amount
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT COUNT(*) FROM transfers WHERE sender_id = :sender AND status = 'completed' AND created_at > now() - interval '1 minute';
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT COUNT(*) FROM transfers WHERE sender_id = :sender AND status = 'completed' AND created_at > now() - interval '1 hour' AND amount_minor >= 900000 AND amount_minor < 1000000;
\echo ---- BEFORE: daily limit
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT SUM(amount_minor) FROM transfers WHERE sender_id = :sender AND status = 'completed' AND created_at BETWEEN date_trunc('day', now()) AND now();
ROLLBACK;
VACUUM (ANALYZE) transfers;
\echo ---- AFTER: one query, covering index (sender_id, created_at) INCLUDE (status, amount_minor) -> index-only scan
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT COUNT(*) FILTER (WHERE created_at > now() - interval '1 minute'), COUNT(*) FILTER (WHERE amount_minor >= 900000 AND amount_minor < 1000000)
  FROM transfers WHERE sender_id = :sender AND status = 'completed' AND created_at > now() - interval '1 hour';
\echo ---- AFTER: daily limit
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT SUM(amount_minor) FROM transfers WHERE sender_id = :sender AND status = 'completed' AND created_at BETWEEN date_trunc('day', now()) AND now();

\echo
\echo ==================== 3. wallet row locks (FOR UPDATE, ascending id) - unchanged plan, contention is the cost
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT * FROM accounts WHERE id IN (:w1, :w2) ORDER BY id FOR UPDATE;
\echo ==================== 4. balance update - BEFORE: one UPDATE per account
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) UPDATE accounts SET balance_minor = balance_minor + 1, updated_at = now() WHERE id = :w1;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) UPDATE accounts SET balance_minor = balance_minor + 1, updated_at = now() WHERE id = :w2;
\echo ---- AFTER: one UPDATE ... FROM unnest() for all accounts of the entry
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) UPDATE accounts SET balance_minor = accounts.balance_minor + d.delta, updated_at = now()
  FROM unnest(ARRAY[:w1, :w2]::bigint[], ARRAY[1, 1]::bigint[]) AS d(id, delta) WHERE accounts.id = d.id;
ROLLBACK;

\echo
\echo ==================== 5. postings insert (+ txid trigger, + covering index) and the balanced-entry check
BEGIN;
INSERT INTO journal_entries (kind, mode, reference, metadata, entry_hash, created_at) VALUES ('x', 'test', 'explain-probe', '{}', 'x', now()) RETURNING id AS je \gset
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) INSERT INTO postings (journal_entry_id, account_id, direction, amount_minor, currency, created_at)
  VALUES (:je, :w1, 'debit', 100, 'PKR', now()), (:je, :w2, 'credit', 100, 'PKR', now());
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT COALESCE(SUM(amount_minor) FILTER (WHERE direction='debit'),0), COUNT(*) FROM postings WHERE journal_entry_id = :je;
ROLLBACK;
