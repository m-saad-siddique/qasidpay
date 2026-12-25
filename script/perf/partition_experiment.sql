-- W3: should postings be partitioned by month? Measured in a throw-away database.
--   docker compose exec -T db psql -X -U qasidpay -d postgres -c 'DROP DATABASE IF EXISTS w3_partition_lab' -c 'CREATE DATABASE w3_partition_lab'
--   docker compose exec -T db psql -X -U qasidpay -d w3_partition_lab < script/perf/partition_experiment.sql > docs/evidence/W3-partitioning.txt
-- 2.4 M postings over 12 months, 5,000 accounts; same columns and indexes as the real
-- table; (a) plain heap, (b) PARTITION BY RANGE (created_at), 12 monthly partitions.
\timing on
\pset pager off
CREATE TABLE plain (id bigserial PRIMARY KEY, journal_entry_id bigint NOT NULL, account_id bigint NOT NULL,
  direction text NOT NULL, amount_minor bigint NOT NULL, currency text NOT NULL DEFAULT 'PKR', created_at timestamp NOT NULL);
CREATE TABLE part (id bigserial, journal_entry_id bigint NOT NULL, account_id bigint NOT NULL,
  direction text NOT NULL, amount_minor bigint NOT NULL, currency text NOT NULL DEFAULT 'PKR', created_at timestamp NOT NULL,
  PRIMARY KEY (id, created_at)) PARTITION BY RANGE (created_at);
SELECT format('CREATE TABLE part_%s PARTITION OF part FOR VALUES FROM (%L) TO (%L)', to_char(m, 'YYYYMM'), m, m + interval '1 month')
  FROM generate_series(date '2026-01-01', date '2026-12-01', interval '1 month') m \gexec
\echo == load 2.4 M rows (1.2 M entries x 2 lines)
INSERT INTO plain (journal_entry_id, account_id, direction, amount_minor, created_at)
SELECT g / 2, 1 + (random() * 4999)::int, CASE WHEN g % 2 = 0 THEN 'debit' ELSE 'credit' END, 100 + (random() * 9900)::int,
       timestamp '2026-01-01' + (g::float / 2400000) * interval '364 days'
  FROM generate_series(1, 2400000) g;
INSERT INTO part (journal_entry_id, account_id, direction, amount_minor, created_at) SELECT journal_entry_id, account_id, direction, amount_minor, created_at FROM plain;
CREATE INDEX ON plain (account_id, id); CREATE INDEX ON plain (journal_entry_id);
CREATE INDEX ON part (account_id, id);  CREATE INDEX ON part (journal_entry_id);
VACUUM ANALYZE plain; VACUUM ANALYZE part;

\echo == 1. the balanced-entry trigger looks up an entry's lines by journal_entry_id (no partition key -> every partition probed)
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT COUNT(*), SUM(amount_minor) FROM plain WHERE journal_entry_id = 777777;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT COUNT(*), SUM(amount_minor) FROM part  WHERE journal_entry_id = 777777;

\echo == 2. one account's statement (recent first, LIMIT 50)
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT * FROM plain WHERE account_id = 42 ORDER BY id DESC LIMIT 50;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT * FROM part  WHERE account_id = 42 ORDER BY id DESC LIMIT 50;

\echo == 3. one account's full balance (what checkpoints now avoid)
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT SUM(amount_minor) FROM plain WHERE account_id = 42;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT SUM(amount_minor) FROM part  WHERE account_id = 42;

\echo == 4. insert throughput: 20,000 two-line entries into the current month
INSERT INTO plain (journal_entry_id, account_id, direction, amount_minor, created_at)
SELECT 2000000 + g / 2, 1 + g % 5000, CASE WHEN g % 2 = 0 THEN 'debit' ELSE 'credit' END, 500, timestamp '2026-12-15' FROM generate_series(1, 40000) g;
INSERT INTO part (journal_entry_id, account_id, direction, amount_minor, created_at)
SELECT 2000000 + g / 2, 1 + g % 5000, CASE WHEN g % 2 = 0 THEN 'debit' ELSE 'credit' END, 500, timestamp '2026-12-15' FROM generate_series(1, 40000) g;

\echo == 5. retention: drop a month of history
\echo    plain: DELETE (+ vacuum)   vs   partitioned: DETACH + DROP (metadata only)
BEGIN; DELETE FROM plain WHERE created_at < '2026-02-01'; ROLLBACK;
BEGIN; ALTER TABLE part DETACH PARTITION part_202601; DROP TABLE part_202601; ROLLBACK;

\echo == sizes
SELECT 'plain' t, pg_size_pretty(pg_total_relation_size('plain')) UNION ALL
SELECT 'part', pg_size_pretty(sum(pg_total_relation_size(inhrelid))) FROM pg_inherits WHERE inhparent = 'part'::regclass;
