# W8 red team - load, soak, spike, chaos (area: load)

**Question:** under sustained, spiky and parallel money traffic, and while web, jobs, the relayer,
PgBouncer and a validator are killed, does every request a client was told succeeded exist
**exactly once** in the ledger, with nothing lost, doubled or left half-written? How fast does the
stack recover, and what does a client see while it recovers?

**How we know:** k6 (`bench/w8_load_mixed.js`) drives mixed traffic from inside the Docker
network: P2P transfers, payments to the instant merchant (create + customer confirm), partial
refunds, and reads. Each money request carries an `Idempotency-Key` `w8L-<run>-*` and is
**retried with the same key and body** on a network error, timeout, 5xx, 429 or 409-in-progress,
the way a correct client does. Every attempt and every acknowledged (2xx) operation is logged.
After each run the **exact money oracle** (`redteam/checks/load_oracle.rb`, inside web) compares
the client's acknowledgements with the database. Then the ledger invariants run: LedgerVerifier
test + live, duplicate references, negative wallets and unbalanced entries.

| file | role |
|---|---|
| `bench/w8_load_mixed.js` | the traffic mix. `PROFILE=const` (RATE, DUR), `spike` (BASE_RATE→PEAK_RATE in 5 s, HOLD, back), `burst` (VUS × ITERS at once) |
| `bench/w8_load_fixtures.rb` | a fresh pool of 30-day-old, funded customers per drill (`BENCH_PREFIX`) + 24 API keys of the instant merchant (spreads the per-key 50/s limit honestly; production limits unchanged) |
| `redteam/load/lib.sh` | sampler (every 5-10 s: host load, CPU/mem of web/jobs/db/relayer/pgbouncer, DB + PgBouncer server connections, idle-in-transaction, lock waits, settlement/chain/outbox backlog, Solid Queue ready jobs), k6 runner, oracle, invariants |
| `redteam/load/drill.sh` | one drill: fixtures → sampler → k6 → analysis → oracle → invariants |
| `redteam/load/chaos.sh` | k6 at 12 it/s while killing web (graceful restart, then SIGKILL), jobs, chain-relayer, PgBouncer, validator 4; marks + an EXIT trap that restarts everything |
| `redteam/load/analyze.py` | p50/p95/p99 per kind and per time window (drift), status mix, recovery per chaos action, resource summary |
| `redteam/load/suite.sh` | the W3 k6 suite on the W8 build, with the load recorded before/after every scenario |
| `redteam/load/db_path_ab.rb` | DB round trip by path (PgBouncer+TLS / direct TLS / plaintext) from inside web |
| `redteam/load/report.py` | folds everything into `docs/evidence/W8-redteam-load.json` (scoreboard suite `load`) |
| `redteam/checks/load_oracle.rb` | the money oracle |

```sh
bin/dlock redteam/load/drill.sh soak  -e PROFILE=const -e RATE=15 -e DUR=30m
bin/dlock redteam/load/drill.sh spike -e PROFILE=spike -e BASE_RATE=15 -e PEAK_RATE=120
bin/dlock redteam/load/chaos.sh 12
bin/dlock redteam/load/drill.sh burst -e PROFILE=burst -e VUS=500 -e ITERS=3 -e TIMEOUT=60s
bin/dlock redteam/load/suite.sh w8
python3 redteam/load/report.py && bin/redteam report
```

What the oracle proves, per run:

* **no lost money:** every client-acknowledged 2xx has its finished idempotency key with the
  same answer, its row, and exactly ONE ledger entry (`transfer:` / `payment:` + `settle:instant:` / `refund:`).
  The amounts match.
* **no double post:** every tagged object (transfer note, payment description and refund note carry
  `w8L-<run>`) is the stored answer of exactly one finished key. A retry that posted twice
  leaves an object that no key points at.
* **no ghosts:** no tagged transfer, refund or succeeded payment lacks its entry, and no entry lacks its row.
* **sums:** the client-acked sums equal the row sums and the ledger posting sums, per kind.
* **settlement + chain:** every succeeded payment is settled exactly once. Every settle/refund entry has
  exactly one chain receipt, all confirmed, with 0 duplicate receipts globally. The backlog has drained.
* **unacknowledged commits** are counted, not failed: the server committed and stored the
  answer, but the client gave up first (timeout or kill). A retry with the key returns it.

## Result in one line

**No client-acknowledged money was lost in any drill.** That covers the 30-min soak, the 8× spike, six kills
under load and a 500-VU burst: 21,654 acknowledged transfers, payments and refunds (26,714 counting the probe and soak run 2), every one exactly once in
the ledger with matching sums, settled exactly once, with exactly one confirmed chain receipt and 0 duplicate
receipts. The drills found **four real bugs, all fixed in this round** (§ Findings):

1. A **double post through an idempotency key** (one key, two transfers).
2. **API tokens dying after 15 min** even while in use.
3. A **boot-time race** that wrote entries without a signed audit record and skipped the W8 money-out
   controls.
4. **HTTP 500 instead of 503** while the database pool was gone.

The host was shared and busy throughout: the macOS 1-min load was 9-59, while the target for latency numbers
is below 6. So **latency numbers here are busy-host numbers.** The correctness results do not depend on load.

## Round 2: the open items closed, re-run on the fixed build (2026-12-21/22, quiet host)

Three more problems were fixed after the first round. Each has a regression test.

| id | problem | fix | test |
|---|---|---|---|
| ld-02 → ld-17 | no load shedding: a spike queued for minutes and client retries made it worse | `W8::LoadShedder` (`config/initializers/w8_load_shedding.rb`), first in the middleware stack. It answers 503 `overloaded` + `Retry-After: 1` before any app code runs when (a) the request waited longer than `LOAD_SHED_QUEUE_MS` (2,000 ms) since Caddy stamped `X-Request-Start` (`deploy/Caddyfile`, overwriting any client value), (b) the kernel accept queue of Puma's listener is deeper than `LOAD_SHED_ACCEPT_QUEUE` (256; Linux `TCP_INFO`, covers callers that bypass Caddy), or (c) the worker's thread backlog is above `LOAD_SHED_BACKLOG` (100; keep-alive requests never reach the accept queue). Nothing has run, so no Idempotency-Key is claimed and a retry with the same key works. `/up` is never shed; `LOAD_SHED=off` disables it | `test/integration/w8_load_shedding_test.rb` |
| ld-04 → ld-18 | web was not restarted after SIGKILL | `docker kill` is a **manual stop** for Docker, and restart policies never apply to it (checked with a probe container: `unless-stopped` → exited, 0 restarts). A real crash now restarts by itself: `init: true` (tini is PID 1) on web, jobs, chain-relayer and pgbouncer, plus `restart: unless-stopped`. The chaos drill now crashes the processes **inside** the container (`kill -9 -1`, like an OOM kill) | `w8_load_shedding_test.rb` (compose `init` + `restart`); chaos2 below |
| ld-19 | after the host slept for 7 h, Solid Queue replayed every missed tick: 560 runs/min per 5-second task, ready backlog 460, jobs + db at 4-5 cores with no traffic | `W8::RecurringNoCatchUp` (`config/initializers/w8_recurring_no_catchup.rb`): missed ticks are skipped (cron behaviour), because every recurring job is an idempotent sweeper. Afterwards: 12 runs/min per 5-second task | `test/services/w8/load_recurring_test.rb` |

Re-runs (1-min host load 3-6; `docs/evidence/W8-load-{spike2,chaos2,chaos3,overload1,soak4}*`; soak3 was invalid (host slept)):

| drill | host load 1-min (start → end, avg) | traffic | HTTP p50 / p95 / p99 | 500 | 503 (shed / DB down) | network errors | money acked (tr / pay / re) | lost | doubled | ghosts | verifier test + live |
|---|---|---|---|---|---|---|---|---|---|---|---|
| spike2 | 3.5 → 3.9 (avg 5.1) | 15 → 120 it/s in 5 s, 60 s, back; 14,311 req | 17 ms / 60 ms / 129 ms | 0 | 0 | 0 | 4,460 / 3,221 / 399 | 0 | 0 | 0 | ✅ ✅ |
| chaos3 (6 kills) | 7.1 → 5.0 | 12 it/s, 15 min, 14,275 req | 20 ms / 70 ms / 292 ms | **0** | 14 (PgBouncer kill) | 197 (web down) | 4,293 / 3,222 / 406 | 0 | 0 | 0 | ✅ ✅ |
| overload1 | 4.5 → 9.4 (avg 11.2, max 20) | 15 → **700** it/s (47×) in 5 s, 60 s, back; 43,820 req | 1.2 s / 5.5 s / 11.0 s | **0** | **29,751 shed** | 121 | 4,867 / 3,227 / 233 | 0 | 0 | 0 | ✅ ✅ |
| soak4 (30 min, caffeinate) | 5.2 → 7.2 (avg 5.5) | 15 it/s steady (19.5 req/s), 30 min, 35,061 req | 18 ms / 57 ms / 217 ms (drift 1.96, gate < 2) | **0** | 0 | 0 | 10,907 / 7,897 / 1,054 | 0 | 0 | 0 | ✅ ✅ |

* **spike2**: the same 8× spike that queued for > 150 s at host load 33-42 in round 1 never queued on a quiet
  host: p95 60 ms, max 744 ms, nothing shed, money exact.
* **overload1** is the test of the shedder: 47× the base rate, far above what one web replica serves. The
  excess got 503 `overloaded` + `Retry-After` straight away (29,751 times) and clients retried with the same
  key. p95 by minute: 42 ms before, 2.9 s and 7.8 s during the peak, then **43 ms in the first full minute
  after it** (the 180 s window still holds the stragglers that started during the peak; p50 there is 23 ms).
  0 × 500, money exact, 11 refunds committed whose answer the client never saw (each returned by a retry
  with its key). Requests that bypass Caddy have no `X-Request-Start`, so they are shed by the accept-queue
  and worker-backlog signals, which react later than the queue-time budget: that is why the p95 of the
  requests that were served during the peak is seconds, not 2 s.
* **chaos3**, after the last fix (`DatabaseConnectionError` → 503, below):

  | action | client-visible errors | recovered | what happened |
  |---|---|---|---|
  | web graceful restart | 92 network | 3.7 s | |
  | web crash (`kill -9` inside) | 105 network | 4.1 s | **restarted by its restart policy** (restart count 0 → 1); no operator |
  | jobs SIGKILL, 20 s down | 0 | – | outbox / settlement caught up |
  | chain-relayer SIGKILL, 30 s down | 0 | – | receipts queued, then drained |
  | PgBouncer crash | 14 × **503** (no 500) | 1.4 s | **restarted by its restart policy** |
  | validator 4 SIGKILL, 45 s down | 0 | – | QBFT 3 of 4 kept finalising |

  Oracle: 0 lost, 0 doubled, 0 ghosts, settlement exact, 3,628 chain receipts all confirmed (finality p50
  0.7 s, p95 2.7 s), LedgerVerifier test + live green.
* **chaos2** (the run before that fix) had one HTTP 500 among 4 × 503 during the PgBouncer crash. Root
  cause: while the PgBouncer container restarted, its DNS name did not resolve for about a second, which
  Rails raises as `ActiveRecord::DatabaseConnectionError`. `rescue_responses` matches the **exact** class
  name, so this `ConnectionNotEstablished` subclass fell through to 500. Every connection-error class is
  now listed (`config/initializers/w8_api_errors.rb`); regression test "every database connection error
  class is a 503" in `test/integration/w8_load_api_errors_test.rb`.
* `soak3` (`W8-load-soak3.txt`) is not valid: the host went to sleep for 6 h in its middle, the idle API
  sessions expired correctly (401) and the run was stopped. `soak4` ran with `caffeinate` holding the host
  awake. The 7 h sleep before it was also the real-world check of ld-19: after waking, the scheduler
  enqueued 4 runs per task in the first minute instead of thousands.
* `bin/perf-check` on the final build, quiet host (`docs/evidence/W8-perf-check-final.txt`): two warm runs
  at 1-min load 4.0-4.8: **p95 37.1 ms and 45.6 ms, p50 17.5 ms, 300 req/s, 0 dropped** - inside the
  reference gate (p95 ≤ 1.25 × 45 ms). A cold run straight after a web restart (YJIT and caches cold, a new
  bench pool) had p95 1.1 s and 130 dropped; the gate is meant for a warm server.

## Runs

Rate = k6 iterations/s: one money op or read each, a payment is 2 HTTP calls. Latency = every HTTP attempt,
retries included.

| drill | build | host load 1-min (start → end, avg) | traffic | HTTP p50 / p95 / p99 | 5xx | network errors / timeouts | 429 | money acked (tr / pay / re) | lost | doubled | ghosts | evidence |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| soak run 1 | before fixes | 10.8 → 27.8 (avg 26.8, max 37) | 15 it/s, 30 min, 34,362 req (19.1 req/s) | 62 ms / 3.0 s / 12.6 s | **0** | 283 (0.8 %) | 137 | 5,121 / 3,630 / 1,051 | 0 | **1** (finding 1) | 0 | `W8-load-soak-run1*` |
| spike | before fixes | 33.7 → 41.3 (avg 35) | 15 → 120 it/s in 5 s, 60 s, back; 9,072 req | 12.8 s / 34.7 s / 53.5 s | **0** | 4,324 (client timeouts at 15 s) | 22 | 1,491 / 984 / 50 | 0 | 0 | 0 | `W8-load-spike*` |
| chaos (6 kills) | idempotency + session fixes | 17.0 → 9.5 (avg 15.2) | 12 it/s, 16 min, 16,493 req | 140 ms / 6.1 s / 10.0 s | 107 (PgBouncer kill, finding 4) | 1,693 (kills) | 4 | 4,602 / 3,233 / 434 | 0 | 0 | 0 | `W8-load-chaos*` |
| burst 500 VUs | all fixes | 58.8 → 42.9 (avg 52) | 500 VUs × 3 it at once, 1,960 req in 50 s | 8.4 s / 12.0 s / 14.2 s | **0** | **0** | 6 (refund `lock_timeout`, retried OK) | 595 / 448 / 15 | 0 | 0 | 0 | `W8-load-burst*` |

* Soak run 2 (`W8-load-soak-run2*`, after the idempotency fix) is **not valid as a soak**. A host stall at load
  56 froze the stack for 15 minutes (minutes 5-20: no request completed), so the idle customer sessions expired
  correctly (401). It also reused the run tag `soak`, so its oracle mixed in run 1's objects. Money was still
  exact (0 lost, 0 ghosts, sums equal); the one "orphan" it shows is run 1's double post. Run names are unique
  from now on.
* A clean 30-min re-soak, the spike and the chaos drill on the fully fixed build, plus `bin/dlock bin/perf-check`
  in a quiet window, were queued. They were cancelled because the W8 lead started `bin/redteam all` on the live
  stack, and kill drills must not overlap it. The commands are at the top of this file.
  `bin/perf-check` was run by the lead in the one quiet window (load 3.4 → 4.6): p95 304 ms, p50 21.6 ms,
  299.8 req/s, 0 dropped, but 37 % non-201. That 37 % is the old random 2000×2000 payee mesh being stepped up
  by W8-bots' behaviour risk; the bench is now a 2-payee ring.

### Soak run 1: drift, resources, backlog (30 min, 15 it/s)

p95 by minute (ms): 276, 1,109, 1,980, 6,619, 11,027, 15,004, 22,624 (host load peaked at 37), then 804, 472,
828, 477, 331, 564, 292, 725 ... and 221-1,585 for the rest. **The drift ratio, last 3 windows vs first 3, is
0.19.** There is no degradation over time: latency follows the host's load, not the run's age.

| container | memory first → max → last (MB) | CPU avg / max (% of one core) |
|---|---|---|
| web (8 Puma × 5) | 1,476 → 1,898 → 1,477 | 117 / 408 |
| jobs | 620 → 797 → 796 | 43 / 150 |
| db (Postgres 17) | 1,359 → 1,459 → 1,183 | 71 / 337 |
| chain-relayer | 220 → 243 → 243 | 30 / 96 |
| pgbouncer | 16 → 22 → 18 | 14 / 38 |

No leak: web came back to its starting RSS. The highest value seen for each DB, pool and backlog sample was:

| sample | max |
|---|---|
| Postgres connections | 107 |
| PgBouncer → Postgres server connections | 97, 38 active |
| idle in transaction | 26 |
| backends waiting on a lock | 26 |
| deadlocks | 0 |
| payments due for settlement | 72 |
| chain legs open | 42 |
| chain txs open | 8 |
| events not swept | 70 |
| Solid Queue ready jobs | 18 |

Every backlog was 0 at the end. Chain finality (payment committed → receipt in a final QBFT block): p50 1.2 s,
p95 12.8 s, p99 36.7 s, over 4,684 receipts.

### Spike: 15 → 120 it/s (8×) at host load 33-42

* **Money exact.** 0 lost, 0 doubled, 0 ghosts, settlement and chain exact.
* 203 operations committed on the server after their client had already given up. They are not lost:
  a retry with the key returns them.
* **No 5xx.** The only 429s were 22 refund `lock_timeout` (hot merchant balance rows).
* **It did not recover within the 150 s after the spike.** p95 went 126 ms → 15 s (client timeout). The queue
  kept growing because nothing sheds load: requests wait in Puma's and PgBouncer's queues (`query_wait_timeout`
  10 s) past the client's timeout. The server then does work nobody is waiting for, and the clients' retries
  (3,621) add to the queue. The ledger stayed exact; availability did not. That is the open item `ld-02`,
  recommendation below.
* Chain finality p95 was 118 s at the peak. The ledger never waited for it.

### Chaos under load (12 it/s, clients retry with the same key, max 8 tries)

| action | service back | client-visible errors | recovered (mark → first 2xx after the last error) | what happened |
|---|---|---|---|---|
| web graceful restart (`compose restart`) | healthy after 28 s | 1,051 network (connection refused while down) | 59 s | one web replica: a graceful restart still means about 30 s without a server. Clients retried and drained the queue |
| web SIGKILL | **not** restarted by Docker (a `docker kill` counts as a manual stop for `unless-stopped`); `compose start` → healthy in 10 s | 605 network | 43 s | in-flight requests were lost on the wire; each was retried with its key → replay or 409, never a second post |
| jobs SIGKILL, 20 s down | up at once | 0 during the outage (10 timeouts 75 s later, host load) | n/a | outbox / settlement sweep paused and caught up; events not swept peaked at 373, then 0 |
| chain-relayer SIGKILL, 30 s down | healthy after 5 s | 0 during the outage | n/a | settlements and receipts queued: up to 128 legs open, then drained. Payments kept succeeding (the ledger never waits for the chain) |
| PgBouncer SIGKILL | healthy after 3 s | **107 × HTTP 500** (finding 4) | 4.7 s | every web/jobs DB connection died. Now 503 + Retry-After |
| validator 4 SIGKILL, 45 s down | healthy 53 s after start | 16 timeouts (host load) | n/a | QBFT 3 of 4 kept finalising; receipts all confirmed |

Oracle after the six kills:

* 4,602 transfers, 3,233 payments and 434 refunds acknowledged; **0 lost, 0 doubled, 0 ghosts, sums equal**.
* 6 transfers and 4 refunds committed whose answer the client never saw (the kill hit them mid-flight). Each
  is stored exactly once, and a retry with its key returns it.
* Settlement exact; 3,671 receipts, all confirmed; 0 duplicate receipts.
* Finality p50 1.7 s, p95 15.6 s.
* LedgerVerifier live was green; **test went red on `audit_chain`**: 17 transfers without a signed audit
  record. That is finding 3, root-caused, fixed, and repaired with `LedgerAudit.backfill!`
  (`W8-load-audit-backfill.json`). The burst run after the fix had test + live green.

### 500 parallel VUs

All 500 VUs started at once on mixed money and read endpoints, at host load 47-59 (the owner's workload plus a
build):

* **0 × 5xx, 0 network errors, 0 deadlocks**; 6 refunds got 429 `lock_timeout` and succeeded on retry.
* Every acknowledged op exactly once; chain receipts exact.
* Up to 100 Postgres connections, 93 PgBouncer server connections, 12 lock waits.
* Latency p50 8.4 s: pure queueing on an overloaded host.

### W3 benchmark suite on the W8 build (`redteam/load/suite.sh w8`, after all fixes)

| scenario | W8 build (load before → after) | FINAL reference (load) | correctness |
|---|---|---|---|
| throttle 200/s vs 50/s | 195 req/s, p95 100 ms; 542 allowed / 1,420 × 429 (7.2 → 14.8) | 191 req/s, p95 110 ms; 508 allowed (5.4 → 7.6) | ✅ about 50 per window |
| double spend 50 × Rs 100 from Rs 500 | p95 1.85 s; **5 ok**, 24 NSF, 21 × 403 step-up (14.8 → 11.4) | p95 489 ms; 5 ok / 45 NSF (5.2 → 5.5) | ✅ exactly 5. The 21 step-ups are W8-bots' burst rule (50 transfers in 0.3 s from one account) refusing before the balance check |
| idempotency storm 50 × same key | **1 new 201** + 7 replays + 42 × 409 (11.4 → 9.0) | 1 × 201, 49 × 409 | ✅ exactly 1 transfer |
| P2P ramp 50 → 450/s | 276 req/s, p50 240 ms, p95 1.07 s, 431 dropped, 7 % 422 AML (9.0 → 7.7) | 174 req/s, p95 3.5 s, 6,369 dropped (5.2 → 13.1) | AML 422s expected |
| hot merchant 150 payments/s | 298 req/s, p50 144 ms, p95 855 ms, 10 dropped, 0 failed (7.7 → 9.0) | 1.6 req/s, p95 94.6 s (11.5 → 27.1) | ✅ |
| instant settlement 40/s | 2,359 paid, p95 142 ms, 0.3 % failed (9.0 → 6.0) | p95 40 s, 1,211 dropped (5.4 → 18.9) | ✅ |

The FINAL reference was itself taken on a busy host. Against the W3 quiet-host numbers (P2P 450/s, p95 44.5 ms),
the W8 build at load 7-9 is slower, which is consistent with the contention analysis below. A quiet-host A/B is
still owed (perf-check was cancelled, see above).

## Is the DB mTLS the slowdown? (A/B at equal load)

The lead's in-process profile at load ~20 measured 94.9 ms per transfer, 66 ms of it SQL for 19 queries. W3 had
16.4 ms and 9.7 ms. Every query was 4-6× slower. Measured interleaved, at the same moment, from inside the
containers (`W8-load-db-path-ab.json`):

| path | SELECT 1 round trip | PK lookup |
|---|---|---|
| pgbench in the db container, loopback, `sslmode=disable` | 0.077 ms | 0.123 ms |
| same, `sslmode=require` (TLS) | 0.102 ms | 0.143 ms |
| web → Postgres direct, TLS (no PgBouncer) | p50 0.13-0.17 ms | p50 0.18-0.24 ms |
| **web → PgBouncer (TLS, verify-full) → Postgres (TLS)** (production path) | **p50 0.22-0.36 ms**, p95 0.55-1.6 ms | p50 0.28-0.47 ms |
| web → Postgres, plaintext | **refused** (no plaintext path exists) | |

* **TLS itself costs about 0.03 ms per round trip.** The PgBouncer hop adds about 0.1-0.2 ms.
* So 19 queries cost about 3-6 ms of transport per transfer. **mTLS is not where the extra ~55 ms goes.**
* The rest is CPU contention on the shared host (Docker VM vCPUs descheduled at host load 20-40), plus lock waits
  that grow when every transaction runs longer.
* The lead's profile also attributes 9.6 ms per transfer to RiskEngine and 3 ms to LedgerAudit; both are
  CPU-bound Ruby and scale with contention too.
* The fixes in this round add one `SELECT … FOR UPDATE` per idempotent request (about 0.3 ms) and at most one
  `UPDATE sessions` per session per minute.

## Findings (all fixed, with tests that fail on the pre-fix code)

| # | finding (how the drill showed it) | fix | proof |
|---|---|---|---|
| 1 | **Double post through one Idempotency-Key.** Soak run 1: key `w8L-soak-t69x40xgefai0` → `tr_16xjmyNTAixTHL6r` (the stored answer) and `tr_YDrVWfvQjOEBVGOJ`, Rs 56.03 each. The first request ran over 30 s on the busy host. The client's retry then found the key "started" with an expired `locked_until`, took it over, and ran the block a second time while the first was still running; both committed. | `app/services/idempotency.rb`: the owner's transaction locks the key row (`FOR UPDATE`) for its whole run. A takeover must win `FOR UPDATE SKIP LOCKED`, which only happens when the owner committed (→ replay) or died (rolled back). The lease is a fencing token: the owner re-checks its own `locked_until`. A live owner → 409 "in progress", never a second run. | `test/services/w8/load_idempotency_test.rb`: slow owner + retry after the lease, a crashed owner, 12 parallel retries. On the pre-fix file 2 of 3 fail ("block ran twice"); on the fix all pass, along with the existing concurrency/money/API suites (33 runs, 0 failures). `W8-load-idempotency-ci.txt` |
| 2 | **API tokens died 15 min after issue, even in constant use.** Soak run 1: from minute 15 every customer call got 401. The API never refreshed `last_seen_at`, so `Session::IDLE_TIMEOUT` counted from creation, although `/api/v1/auth/token` advertises `expires_in` 12 h. | `Api::V1::BaseController#authenticate_user!` calls `session.touch_seen!` (at most one UPDATE per minute). Unused tokens still idle out after 15 min, and the 12 h absolute limit holds. | `test/integration/w8_load_api_session_test.rb` |
| 3 | **Fail-open at every process boot: entries without a signed audit record, freeze/breaker checks skipped.** Chaos: 17 transfers in 3 clusters, right after each of the 3 web boots. `LayersSchema.ready?` stamped its 30 s "not migrated" cache *before* its query ran, so every thread arriving during the first (slow) check got `false`. `Ledger.post!` then skipped `LedgerAudit.record!`, and the MoneyOutFreeze and merchant-breaker checks were skipped. The LedgerMonitor caught it (verifier `audit_chain` red, freeze #1 updated): the defence held by **detection**, not prevention. This is the likely origin of freeze #1's first "300 unaudited entries" too. | `app/services/layers_schema.rb`: only a *completed* negative check is cached; an unknown state runs the check. Defence in depth: `LedgerAudit.mac_key` retries a cold vault failure 3 × 200 ms before `record!` fails open. Repair: `LedgerAudit.backfill!` of the 17 entries (flagged `backfilled`); verifier test + live green afterwards. Freeze #1 was **not** touched (it needs two ops users). | `test/services/w8/load_layers_schema_test.rb` (fails on the pre-fix file: "a second thread got false while the first check was in flight"), `test/services/w8/load_audit_key_test.rb`; with the layers audit/monitor/breaker, appsec fuzz and ledger property tests: 39 runs, 0 failures |
| 4 | **HTTP 500 while the database was briefly unreachable.** PgBouncer kill: 107 × 500 `internal_error` in about 5 s. | `config/initializers/w8_api_errors.rb`: `ConnectionNotEstablished` / `ConnectionTimeoutError` / `ConnectionFailed` → **503** + `Retry-After: 1` in the API error shape, with no host, port or class names. | `test/integration/w8_load_api_errors_test.rb` |

Deployed: image rebuilt, web + jobs + chain-relayer restarted (`W8-load-idempotency-ci.txt`). The lead's full
source-mounted ci afterwards: 421 runs, 0 failures, Brakeman 0.

## Open items / recommendations

* **Load shedding (ld-02).** Past capacity, latency grows until clients time out; work continues for requests
  nobody waits for, and retries amplify the queue. Options:
  * Caddy sets `X-Request-Start`; a small Rack middleware answers 503 + `Retry-After` when the queue time
    exceeds about 5 s (on non-money GETs first, and on money POSTs before `idempotent` claims the key: nothing
    is lost, the client retries the same key).
  * Lower PgBouncer `query_wait_timeout` (10 s) to about 3 s.
  * The clients (SDK, mobile) should use jittered exponential backoff.
* **Zero-downtime web deploys.** With one web container, even a graceful restart gives about 30 s of refused
  connections. Two web replicas behind Caddy, restarted one at a time (Kamal does this in production), would
  remove the window.
* **Docker restart policy and `docker kill`.** A SIGKILLed web is not restarted by `unless-stopped` when the
  kill comes from the Docker API. A real OOM kill is restarted. Production should rely on an orchestrator health
  check (Kamal / systemd), not the compose policy.
* **Hot instant-merchant refunds serialise** on the merchant's settled/receivable rows and the breaker row
  (held until the idempotency transaction commits). Under bursts some get 429 `lock_timeout` after 5 s, and the
  retry succeeds. That is correct, and it bounds refund throughput per merchant to about 1/lock-hold time.

## Scoreboard

`docs/evidence/W8-redteam-load_chaos.json` (suite `load_chaos`; `load` would collide with the scoreboard's
`-load.json` side files) is built by `python3 redteam/load/report.py`; then `bin/redteam report`.

* ld-01 soak, ld-02 spike, ld-03..08 the six kills, ld-09 chaos money oracle, ld-10 burst, ld-11 suite gates,
  ld-12 DB transport, ld-13..16 the four fixes.
* **ld-01, ld-07 and ld-09 stay FAIL**: they are the runs that found findings 1-4. They were fixed with tests;
  re-runs on the fixed build are pending.
* **ld-02 stays FAIL** for load shedding.

