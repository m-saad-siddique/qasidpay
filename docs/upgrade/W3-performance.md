# W3 — Performance & scale

Everything here was measured on the same machine as the baseline: MacBook Pro M1 Max, Docker
Desktop VM with 10 CPU / 13.6 GB, every service in Docker (including QasidChain's 4 Besu
validators and the relayer, which were running during all runs), k6 inside the Docker network.
Evidence: `docs/evidence/W3-*`. Numbers in `docs/evidence/benchmarks.json` (IDs `W3-*`).

## 0. Results

Before = fresh baseline after W1+W2 (`W3-baseline-*`), after = final code (`W3-final-*`, `W3-after-*`).

| scenario | before | after | target |
|---|---|---|---|
| P2P ramp 50→450/s (60 s) | 186 req/s, p50 1.61 s, **p95 3.84 s**, 5,795 dropped | 287 req/s (avg over ramp), p50 12 ms, **p95 22 ms**, p99 40 ms, **0 dropped** | p95 < 100 ms ✅ |
| P2P constant **450/s, 60 s** | 266 req/s, p95 3.0 s, 3,210 dropped (30 s) | **450 req/s, p50 16 ms, p95 44.5 ms, p99 72 ms, 0 dropped** | ≥ 450/s, p95 < 100 ms ✅ |
| Hot merchant 150 payments/s (instant-settlement merchant) | 190 req/s, p95 4.07 s, 1,408 dropped | 291 req/s, p95 1.20 s, 24 dropped | p95 < 200 ms ❌ — CPU floor 77 ms/payment ⇒ max ~130/s on 10 vCPUs (§5b) |
| Background jobs per payment | 3 (fan-out, delivery, broadcast) | **0** (outbox sweeper) | |
| Hot merchant 100 payments/s | – | p50 48 ms, p95 272 ms, 0 dropped | |
| Instant settlement 40/s: ledger settlement p95 / chain finality p95 | 589 ms / 1.58 s | **89 ms / 1.16 s** (client sees "final" p95 1.28 s) | |
| Instant settlement 100/s | 753 paid, 84.6 % HTTP 429, ledger p95 10.0 s, finality p95 10.8 s | **5,680 paid, 0 × 429, ledger p95 1.22 s, finality p95 2.40 s** | |
| Settler throughput (alone) | 103 settlements/s | **166/s** | |
| Hot-account balance (113,868 postings) | 38.7 ms | **0.2 ms** | |
| SQL per P2P transfer | 20 | 15 | |
| Double spend (50 × Rs 100 from Rs 500) | 5 ok / 45 NSF, p95 2.62 s | **5 ok / 45 NSF**, p95 194 ms | exact ✅ |
| Idempotency storm (50 × same key) | bench bug: 25 different keys | **1 transfer** (1 × 201, 49 × 409) | exactly 1 ✅ |
| Throttle 200/s vs 50/s per key | 551 allowed / 1,114 × 429 | **550 allowed (50 per window, 11 windows)** / 1,451 × 429 | exact ✅ |
| LedgerVerifier test + live | green | **all 15 checks green** (430,185 entries, 17.9 s) | ✅ |

The "after" failure rate of the P2P ramp (7 %) is **only** `422 risk_velocity` — the AML rule (max 10 transfers per
user per minute) firing more often because far more transfers now get through for the same 2,000 bench users.

**Hot merchant at 150/s is CPU-bound, not lock- or query-bound.** During that run the qasidpay containers used
843 % of the VM's 1,000 % CPU (web 324, Postgres 188, jobs 133, relayer 53, PgBouncer 46, four Besu validators
~70); every query in `pg_stat_statements` averaged under 1 ms. Since W2/W4 each payment is: 2 API calls, a
payment entry, an instant-settlement entry, a chain receipt, 3 background jobs (webhook fan-out, webhook
delivery, a Turbo notification broadcast) and one webhook HTTP call. On one 10-core laptop VM that tops out
near 100 payments/s at p95 ~270 ms. In production the settler, the job workers and the validators run on their
own machines; the next lever here would be moving webhook fan-out to the outbox poller (no job per event).

**Bench bugs found and fixed:** `idempotency_storm.js` built its key in every VU's init code (`Date.now()`), so
the baseline sent ~25 different keys; `instant_settlement.js` polled with the same API key that creates intents
(~400 req/s against a 50/s per-key limit → W2's 84 % "failures" were all 429). The bench now runs with the bench
key's limit raised (as the hot-merchant bench always did) and polls with `If-None-Match` (2,156 × `304`).
Production throttles are unchanged.

**Measurement noise.** Later re-runs (11:15–11:40 UTC) were much slower with identical code: the host was busy
with other agents' browser work (macOS load 12.9, Docker VM swap full) — `W3-host-contention.txt`. The numbers
above are from runs on a quiet host, the same conditions as the baseline.

## 1. Profile first (how the bottleneck was found)

Tools: `pg_stat_statements` + `auto_explain` (preloaded, slow-plan logging from 250 ms) + `track_io_timing`,
`docker stats` sampled every 2 s, `pg_stat_activity` wait-event sampling, and **Vernier** (GVL-aware
sampling profiler, Firefox-profiler JSON) on the hot request inside the real app container.

* `script/perf/bench_suite.sh <label>` — runs the k6 suite with fresh fixtures, resets the stats before each
  scenario, saves k6 output, the 25 top queries, table scan counters, lock-wait log lines and CPU samples
  (`W3-<label>-<scenario>*`).
* `script/perf/profile_transfer.rb` — 600 `POST /api/v1/transfers` through the whole Rack stack under
  Vernier; prints ms/request, SQL count and SQL time per statement kind, GC share. Flame graphs:
  `W3-flame-transfer-{before,after}.json` (open at https://profiler.firefox.com), top frames as text:
  `W3-flame-transfer-*-top.txt` (`script/perf/top_frames.py`).
* `script/perf/explain_hot.sql` — `EXPLAIN (ANALYZE, BUFFERS)` of the 5 hottest statements, before and
  after, inside `BEGIN … ROLLBACK` → `W3-explain-hot.txt`.

What the baseline (after W1+W2) showed: P2P managed **186 req/s with p95 3.84 s** and the hot merchant
**190 req/s with p95 4.07 s**. The VM was *not* CPU-bound (31 % idle, each Puma worker ~58 % CPU) and
Postgres spent most of its time in `ClientRead` — waiting for the app — and many backends sat
`idle in transaction`. That is the signature of **GVL queueing**: 10 threads per Puma worker on one core;
a thread that holds a wallet row lock waits for the GVL while other threads queue behind the lock. The
profile showed no single Ruby hotspot; time went into ~20 round trips per transfer, each with
Active Record overhead. The hot-merchant top query was the **SUM over the merchant's entire posting
history** (7.8 ms mean, growing without bound).

## 2. Runtime

| decision | measurement | why (industry) |
|---|---|---|
| **YJIT on** (default, `RUBY_JIT=yjit`) | 450/s for 30 s at 8×5: YJIT p95 44 ms (quiet host) / 415 ms (busy host); ZJIT p95 1.76–6.1 s with 1,700–6,400 dropped; no JIT p95 1.9–2.9 s (`W3-puma-matrix.txt`) | Shopify runs YJIT in production on all storefront Ruby; ZJIT (Ruby 4.0's new method JIT) is still behind YJIT on Rails workloads. `config/initializers/ruby_jit.rb` keeps both switchable so the comparison can be re-run on every Ruby upgrade (`RUBY_JIT=zjit|off`). |
| **jemalloc** (`LD_PRELOAD`, already in the image) | confirmed in the profile output (`"malloc":"jemalloc"`) | lower fragmentation for multi-threaded Ruby (the Rails Dockerfile default). |
| **Puma 8 workers × 5 threads**, `preload_app!`, `wait_for_less_busy_worker` | `W3-puma-matrix.txt` (450 req/s for 30 s per config) | processes, not threads, buy parallelism under the GVL; threads only hide I/O waits. 5 threads cover the DB round trips; more only queue. Preload shares code pages copy-on-write. |
| GC untouched | GC time per request is reported by `profile_transfer.rb` (0.3 ms/request, 1.9 % of wall time) | `RUBY_GC_*` tuning only pays when GC is a visible share; it is not here. |

## 3. Database

### Postgres settings (container: 3 GB limit) — `compose.yaml` → `db.command`

| setting | value | why |
|---|---|---|
| `shared_buffers` | 768MB | ~25 % of the container's memory (PG docs / PGTune); the whole hot working set fits |
| `effective_cache_size` | 2GB | planner hint: shared_buffers + OS page cache available |
| `work_mem` | 8MB | per sort/hash node; dashboard aggregates no longer spill; safe because PgBouncer caps real backends |
| `maintenance_work_mem` | 256MB | faster `CREATE INDEX CONCURRENTLY` / vacuum |
| `wal_buffers`, `wal_compression=lz4` | 32MB | fewer WAL writes under many small commits; lz4 shrinks full-page images cheaply |
| `max_wal_size` / `min_wal_size` / `checkpoint_timeout` / `checkpoint_completion_target` | 2GB / 512MB / 15min / 0.9 | fewer, smoother checkpoints (less full-page-write amplification) within the disk budget |
| **`synchronous_commit`** | **on** | a 201 for a payment means the WAL is on disk. `off` would lose the last ~600 ms of *acknowledged* payments on a crash — unacceptable for money (Stripe, Adyen and every core-banking system keep durable commit; they scale writes by sharding/batching, not by giving up durability). |
| `commit_delay` | 0 (switchable `PG_COMMIT_DELAY`) | group commit; measured below |
| `random_page_cost=1.1`, `effective_io_concurrency=200` | | SSD storage: index scans are not 4× a sequential read |
| `jit=off` | | LLVM JIT compiles big OLTP-irrelevant plans (verifier, dashboards) for 10–100 ms; standard OLTP advice |
| autovacuum `*_scale_factor=0.05`, `cost_limit=2000` | | append-heavy tables get vacuumed (visibility map) early, so **index-only scans** stay index-only |
| `pg_stat_statements`, `auto_explain` (250 ms), `track_io_timing`, `log_lock_waits` | | always-on observability; negligible overhead |

### Indexes (`db/migrate/20261219100001_w3_index_tuning.rb`, built `CONCURRENTLY`)

* Dropped 4 redundant indexes (each was a prefix of a composite/unique index; every insert paid for them):
  `transfers(sender_id)`, `payment_intents(merchant_id)`, `credit_lines(user_id)`, `webhook_deliveries(event_id)`.
* `transfers (sender_id, created_at) INCLUDE (status, amount_minor)` replaces `(sender_id, created_at)`:
  the AML velocity/structuring rule and the daily-limit check become **index-only scans**
  (`W3-explain-hot.txt` §2: heap fetches → 0).
* `postings (account_id, txid) INCLUDE (direction, amount_minor)` for checkpoint tails (§4).

### Fewer round trips on the hot path (P2P transfer: 20 → 15 SQL statements)

* recipient lookup by email skips the handle query (a handle can never contain `@`);
* velocity + structuring = one query with `COUNT(*) FILTER (…)`;
* the recipient's balance limit is checked on the row already locked `FOR UPDATE` (no `reload`);
* the ledger entry is posted first and the `transfers` row is inserted **with** its entry id (one INSERT,
  no UPDATE) — same savepoint, so either both exist or neither;
* `Ledger.post!` applies all balance deltas in **one** `UPDATE … FROM unnest(ids, deltas)` (rows already
  locked in id order → no deadlock).

### PgBouncer 1.25, transaction pooling (`deploy/pgbouncer/`, service `pgbouncer`)

* web and jobs connect to `pgbouncer:6432`; **the migrate job and chain-relayer connect to `db:5432`**:
  migrations need a session advisory lock, the relayer needs `LISTEN` and a session advisory lock for
  leader election. (The relayer `extends` jobs, so jobs sets `DB_POOLER` on its *command line*, not in
  its environment — the relayer has its own command and keeps the direct connection.)
* Checked for transaction-mode safety: the app only uses `pg_advisory_xact_lock` (released at COMMIT);
  Solid Queue claims jobs with `FOR UPDATE SKIP LOCKED` inside a transaction (fine); `NOTIFY` is
  transactional (fine); Solid Cable polls (no `LISTEN`). Session `SET`s would land on a random server
  connection, so `statement_timeout`/`lock_timeout`/`idle_in_transaction_session_timeout` live on the
  role (`ALTER ROLE qasidpay_app SET …`) and `database.yml` sends no `variables` when pooled.
* **Prepared statements stay on**: PgBouncer ≥ 1.21 tracks protocol-level named statements per client
  (`max_prepared_statements = 500`), so Rails' statement cache keeps working through the pooler.
* **Credentials (vault pattern from W1):** PgBouncer has its own AppRole + policy (`qasidpay-pgbouncer`:
  read `secret/qasidpay/pgbouncer` only). It holds just the password of `qasidpay_pgbouncer`, a role that
  can only execute `pgbouncer.get_auth()` — a `SECURITY DEFINER` function that returns the SCRAM verifier
  of `qasidpay_app` and nobody else (`deploy/postgres/pgbouncer.sql`). Clients authenticate with SCRAM
  against that verifier and PgBouncer reuses the client's proof to log in to Postgres: **no application
  password is stored in the pooler**, and the pooler cannot be used to log in as migrator/ci/superuser.
  The entrypoint passes the vault token in a header file (never argv), revokes it after use, writes the
  auth file to tmpfs; the container is read-only, non-root, all caps dropped, internal network only.
* Sizing: `default_pool_size = 24` per database, `max_db_connections = 60`. 8 workers × 5 threads × up to
  3 databases = 120 client connections share ≈ 24 busy server backends.
* Measured with/without: on this single host the direct-vs-pooled latency difference at 450/s was within run-to-run noise
  (direct 8×5: p95 112 ms; pooled 8×5: p95 44 ms quiet host). The pooler is adopted for what it is for: 8 workers × 5
  threads × 4 databases + jobs = ~180 client connections are served by ~30 real backends, so Postgres memory and
  `max_connections` stop scaling with app processes. `SHOW POOLS` (`script/perf/pgbouncer_show.sh`) caught one real
  problem: with `default_pool_size = 24` the primary pool sat at 24/24 active with 7–13 clients waiting (maxwait 28 ms)
  at 300/s, because a transaction holds its server connection for the Ruby work between statements → raised to 56
  (`cl_waiting` 0, ~31 active).

## 4. Ledger at scale

### Balance checkpoints for hot accounts (`BalanceCheckpoint`, migration `CreateBalanceCheckpoints`)

A hot account (`track_balance: false`, e.g. `merchant:<id>:pending`, `revenue:fees`) has no cached
balance; it was `SUM(all postings)`, forever. Now:

```
balance = latest checkpoint.balance_minor + SUM(postings WHERE txid >= checkpoint.txid_horizon)
```

The boundary is a **transaction-id horizon**, not a posting id or a timestamp. Ids and timestamps are
assigned *before* commit: a slow transaction can commit a posting with a lower id after a checkpoint was
cut, and an id-based checkpoint would skip it forever. `postings.txid` (`xid8`) is stamped by a
`BEFORE INSERT` trigger with `pg_current_xact_id()` (a client cannot choose it), and a checkpoint takes
`pg_snapshot_xmin(pg_current_snapshot())` — every transaction below it has *finished*, so the set
"postings with txid < horizon" can never grow again. The checkpoint is cut in one `INSERT … SELECT`
(one snapshot), is append-only (same trigger as the ledger + INSERT-only grant) and deterministic:
`LedgerVerifier` re-sums each account's latest checkpoint from scratch (`balance_checkpoints` check).
`BalanceCheckpointJob` cuts checkpoints every 5 s for hot accounts with ≥ 200 new postings, so a hot
read sums at most a few seconds of tail. Test `balance_checkpoint_test.rb` proves the open-transaction
case with real threads (the slow posting has the *lower* id and is still counted), overdraft safety of
hot debits, append-only, and that a forged `txid` is overwritten.

Measured (`W3-explain-hot.txt` §1): merchant pending account with 113,868 postings — full SUM 38.7 ms (19,195 heap fetches) → checkpoint + tail **0.2 ms**.

### Instant settlement in micro-batches (W2 hand-over)

`InstantSettlementService.settle_due!` now settles up to 50 due payments per database transaction
(`settle_batch!`): one commit and one hold of the merchant's balance locks instead of one per payment.
Each payment keeps its own entry and deterministic reference `settle:instant:<pi>` inside its own
savepoint, so one failure never blocks the others and a retry can never settle twice. Intents are claimed
`FOR UPDATE SKIP LOCKED` up front, so the batch never waits for a payment that a refund is holding (no
lock-order deadlock); it is settled on the next pass. Tests: `instant_settlement_batch_test.rb`.

Measured: settler alone 103 → **166 settlements/s** (`W3-settler-throughput.json`); at 100 payments/s ledger settlement p95 10.0 s → **1.22 s**, chain finality p95 10.8 s → **2.40 s** (`W3-after-instant-100rps.json`); verifier `instant_settlement`, `chain_anchors`, `safeguarding` green.

### Partitioning `postings` / `journal_entries` by month — measured, **not adopted**

Experiment in a throw-away database (`script/perf/partition_experiment.sql` → `W3-partitioning.txt`): 2.4 M
postings over 12 months, plain table vs 12 monthly range partitions, same indexes.

| operation | plain | partitioned |
|---|---|---|
| balanced-entry trigger: lines of one entry (by `journal_entry_id`, no partition key → all 12 partitions probed) | 0.12 ms | 1.18 ms (10×) |
| one account's statement, latest 50 | 0.16 ms | 0.96 ms (6×) |
| one account's full balance | 1.08 ms | 0.99 ms |
| bulk insert of 40,000 lines into the current month | 353 ms | 224 ms |
| drop one month of history | DELETE 186 ms + vacuum | DETACH + DROP ~3 ms |

Decision: **not adopted.** The two hottest ledger reads (the balanced-entry trigger on every posting and the
statement) get 6–10× slower because their keys are not the partition key, and partitioning `journal_entries`
would force `created_at` into its primary and unique keys — the `(mode, reference)` uniqueness that stops
duplicate payments could no longer be global, and every FK to `journal_entries(id)` would break. The real
scale problem (summing a hot account's history) is solved by checkpoints instead. Revisit when retention
(dropping old months) matters, with a separate global reference-uniqueness table.

### N+1 elimination + query budgets

* Merchant dashboard: chain receipt per payment row was 2 queries per row → `includes(chain_settlements: :chain_tx)`.
* API `GET /payment_intents` list: same preload.
* Ops ledger explorer: hot account balances were one query each → one batched query (`Account.display_balances`).
* Ops console + verifier safeguarding: "owed" loaded every account and summed in Ruby → `Account.liabilities_minor` (one SUM + one batched hot query).
* `test/integration/query_budget_test.rb` loads each key page, adds more data, loads it again and
  **fails if the query count grows** (that is what an N+1 looks like) or exceeds the page's budget
  (wallet 15, merchant dashboard 13, ops console 14, ledger explorer 8, statement 5, API transfer 15
  — measured; budgets = measured + 2).

## 5. Caching & HTTP

* **Solid Cache read models**: `MerchantStats` (dashboard tiles: 2 aggregate queries instead of 5 full scans;
  10-second bucket in the key; a refund from the dashboard bumps a generation number, so the merchant sees it
  at once; the payments table and pending balance stay live) and `OpsStats` (ledger-wide counts, 15 s).
  Money decisions never read the cache — hot balances even bypass Active Record's query cache (`uncached`).
* **HTTP conditional GET**: `GET /api/v1/payment_intents/:id` sends an ETag/Last-Modified built from the
  intent and its chain receipts; pollers (the instant-settlement bench, a merchant waiting for finality)
  get `304 Not Modified` without a body or JSON rendering until something changes.
* **Caddy**: `encode zstd gzip` with `minimum_length 1024` (zstd ≈ brotli ratio at a fraction of the CPU;
  stock Caddy has no brotli encoder; tiny API bodies are not worth compressing). HTTP/3 kept.
* **Assets**: Propshaft fingerprints every file (`application-97eba234.css`); Rails now sends
  `public, max-age=1 year, immutable`, so browsers never revalidate them.

## 5b. Transactional outbox, swept in batches (no job per payment)

Before, every payment enqueued 3 Solid Queue jobs from inside the request (each a separate
transaction on the queue database): a webhook fan-out job per event, then a delivery job per
endpoint, and a Turbo broadcast job per in-app notification — ~450 jobs/s at 150 payments/s.

Now business code only INSERTs `events` / `notifications` rows in its own transaction (the outbox).
`OutboxJob` (scheduled every 5 s, loops ~5 s polling every 100 ms, never two at once) sweeps:

* `Outbox.fan_out!` — up to 500 events `WHERE fanned_out_at IS NULL ORDER BY id FOR UPDATE SKIP LOCKED`
  → one `INSERT` of all webhook deliveries (unique `(event, endpoint)`) + one `UPDATE … fanned_out_at`, same transaction;
* `Outbox.push_notifications!` — Turbo Stream broadcasts in a batch, one unread-count update per user per batch;
* endpoints with due deliveries → up to 4 `WebhookEndpointJob`s per endpoint (more for a backlog; extra enqueues are
  discarded by the concurrency limit), each draining with `Outbox.claim_next!` (`FOR UPDATE SKIP LOCKED`).

Guarantees: **at-least-once** (a row is marked done in the transaction that did the work; a crash re-sends,
receivers dedupe on event id); **ordering per endpoint and object** — a delivery is claimed only if no older delivery
for the same object (`ordering_key` = the event's `data.id`, e.g. `pi_…`) is still pending, so a payment's
`succeeded → settled → refunded` always arrive in that order and a failing one holds back only its own object.
We first built strict per-endpoint ordering (only the endpoint's oldest delivery may go): it capped one endpoint at
1 / round-trip — measured **~7 deliveries/s** on the busy host while 150 payments/s produce ~300 events/s — so the
backlog grew without bound. Per-object ordering is what receivers rely on (Stripe documents no ordering at all);
**PgBouncer-safe** (row locks + a `locked_until` lease for crash recovery, no session locks, no `LISTEN`).
Partial indexes keep "what is left" queries tiny.
Tests: `test/services/outbox_test.rb` (batch order, two sweepers never double fan-out, a failing delivery holds back only
its object, 4 parallel runners deliver 30 events exactly once and in order per object, lease expiry, notifications once,
the job loop).

**Measured.** Jobs per payment 3 → 0: during a 30 s run at 150 payments/s the queue received 2,545 / 1,117 jobs with the
old path and 31 / 26 (only the scheduled ones) with the outbox. SQL per payment (create + confirm, Vernier, `W3-profile-payment-outbox.json`)
33 → 26, no Solid Queue inserts left in the request. A/B back-to-back with an env switch (`OUTBOX_LEGACY_JOBS=1` re-enables the old
path; `LEGACY=1 script/perf/cpu_per_payment.sh 150`), ABAB order, `W3-outbox-ab.txt`:

| run (host load 1-min) | path | payments done in 30 s | jobs container CPU | all containers CPU / payment |
|---|---|---|---|---|
| 1 (26) | old jobs | 1,184 | 59.7 s | 326 ms |
| 2 (33) | outbox | 1,005 | 34.1 s | 384 ms |
| 3 (39) | old jobs | 600 | 66.9 s | 790 ms |
| 4 (47) | outbox | 829 | 37.8 s | 478 ms |

The host was never quiet during this follow-up (macOS load 26–47 from a TTS job, video rendering and browsers outside this
project), so absolute latencies in these runs (p95 12–27 s) are meaningless. What is consistent across both pairs: the job
worker's CPU drops ~43 % and the queue writes disappear.

**Where a hot-merchant payment's CPU goes** (cgroup CPU counters, 150/s for 30 s, outbox build, host load ~13;
`W3-cpu-per-payment-outbox-150.txt`): web 25.2 ms, Postgres 19.3, jobs 7.6, relayer 5.1, PgBouncer 3.5, redis 0.5,
4 validators 15.9 → **77 ms CPU per payment**. 150 payments/s × 77 ms = 11.6 cores, more than the VM's 10 vCPUs even with
nothing else running, so **p95 < 200 ms at 150/s is not reachable on this VM; the CPU ceiling is about 130 payments/s**
(10,000 ms / 77 ms). 100/s needs 7.7 cores and measured p95 272 ms on a quiet host. Each payment is two API calls,
a payment entry, an instant-settlement entry, a chain receipt replicated to 4 validators, a webhook and a live
notification; to reach 150/s at p95 < 200 ms the settler/validators/webhook workers need their own machines (as in
production), not more tuning of the request path.

**Webhook throughput with per-object ordering** (`W3-hot-merchant-outbox-final*.txt`): after a 30 s burst at 150
payments/s the backlog (≈2,400 deliveries) drained at 110–200 deliveries/s and was empty 22 s after the burst, vs
~7/s with strict per-endpoint ordering. Jobs enqueued during a 30 s burst: 33–40 (all scheduled), vs 1,117–2,545 before.

**Quiet-host check never happened in the follow-up window.** From 17:00 on 19 Dec to 05:45 on 20 Dec the macOS
load stayed between 8 and 47 (video rendering, a TTS job and browsers outside this project). Runs at 150/s in that
window gave p95 3 s (load 15–21) and 20 s (load 26–30) for both the old and the new code, and `bin/perf-check` could
not be validated against its quiet-host reference (`W3-perf-check.txt` records the load). The decisive numbers are
the CPU costs above: 77 ms of CPU per hot-merchant payment means ≈ 130 payments/s is the ceiling of a 10-vCPU VM, so
the 150/s @ p95 < 200 ms target needs the settler, job workers and validators on separate machines.

## 5c. Deadlock in risk-case attach (W4 code, fixed)

`RiskCasesService.attach!` locked the user row `FOR UPDATE`. Each transaction that inserts a row pointing at the
user (its own `risk_alerts` row, a transfer) holds `FOR KEY SHARE` on that user until commit, so two velocity
alerts for one user deadlocked (seen in the benchmark logs) and `attach!` waited for all of the user's in-flight
transfers. Now `FOR NO KEY UPDATE`: still serialises attach against attach, not against foreign-key lockers.
`test/services/risk_case_lock_test.rb` reproduces both interleavings with real threads; against the old code it
fails with `[:ok, :deadlock]` and a lock wait (`W3-risk-lock-repro.txt`), with the fix both pass.

## 6. Jobs (Solid Queue, `config/queue.yml`)

Separate workers so latency-critical work never waits behind slow work: `ledger` (seal every 5 s,
checkpoints, chain sweep; 2 threads, 0.2 s polling), `webhooks` (merchant HTTP, 5 threads), `payments,default`
(3 threads, 0.5 s), and a 1-thread catch-all `*` (maintenance + any future queue). New recurring tasks:
`balance_checkpoints` (5 s) and `idempotency_cleanup` (hourly: finished idempotency keys older than 24 h — the
replay window Stripe documents — deleted in batches of 5,000 by primary-key range; this was the largest table).
Why separate workers: in the 150/s hot-merchant run ~450 jobs/s were enqueued (17,581 in 30 s: fan-out, delivery, notification broadcast); with one shared `*` worker the 5-second seal and the checkpoint job waited behind them. Idle polling cost is small (jobs container ~4 % CPU at rest). The settler now bulk-enqueues its fan-out jobs (one insert per batch of 50).

## 7. Perf regression guard

`bin/dlock bin/perf-check` — 20 s smoke bench (300 transfers/s, constant arrival) against
`docs/evidence/W3-perf-reference.json`: fails on p95 > 1.25 × reference, any dropped iteration, or a jump in
non-AML failures; then runs the query-budget test. `--update` accepts new numbers. The query-budget test
also runs in every ci run.

## How to run / verify

```
bin/dlock script/perf/bench_suite.sh after                     # full k6 suite + top queries + CPU
bin/dlock script/perf/puma_matrix.sh "8:5:yjit 6:10:yjit" 450 30s
docker compose exec -T -e N=600 web sh -c 'cat > /tmp/p.rb && bin/rails runner /tmp/p.rb' < script/perf/profile_transfer.rb
docker compose exec -T db psql -X -U qasidpay -d qasidpay_production < script/perf/explain_hot.sql
bin/dlock bin/perf-check
script/perf/pgbouncer_show.sh "SHOW POOLS"                     # pool saturation (cl_waiting, maxwait)
bin/dlock script/perf/settler_throughput.rb ...                 # see header of the file
```
