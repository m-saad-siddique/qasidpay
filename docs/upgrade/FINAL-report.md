# QasidPay upgrade: final report (W1 to W6)

QasidPay is a sandbox e-money wallet, payment gateway and ops console. It runs on a double-entry
ledger that Postgres itself protects, with a permissioned settlement chain next to it. This
report sums up the whole "best version" upgrade. Each workstream has its own detailed write-up:
[W1 security](W1-security.md) · [W2 chain](W2-chain.md) · [W3 performance](W3-performance.md) ·
[W4 features](W4-features.md) · [W5 UI](W5-ui.md) ([audit](W5-ui-audit.md)) · W6 (this file).

## 1. What each workstream delivered

| | Delivered | Main evidence |
|---|---|---|
| **W1 Security & vault** | OpenBao vault (AppRole per workload, transit envelope encryption for PANs), least-privilege DB roles (runtime role is DML-only), passkeys (WebAuthn L3) + passkey step-up bound to amount and payee, SSRF-safe webhooks (DNS pinning), maker-checker, device/session management, TLS 1.3 + PQ hybrid key exchange, HTTP/3, CSP reporting, supply-chain scan | `W1-*` (db roles, vault, security-scan, edge headers) |
| **W2 QasidChain** | 4 Besu QBFT validators. Ledger blocks are anchored on-chain, instant settlement receipts (p95 finality ~1.2–1.6 s), public and ops explorers, resilience drills | `W2-chain-*` |
| **W3 Performance** | PgBouncer, Puma 8×5 + YJIT, Postgres tuning, balance checkpoints for hot accounts, micro-batched instant settlement, a transactional outbox with 0 jobs per payment, query budgets, `bin/perf-check` | `W3-*`, `benchmarks.json` |
| **W4 Features** | Payment links, auth & capture, disputes, Connect, subscriptions with mandates, invoices, payouts, reserves, multi-currency + FX, Raast, bills, split, pots, budgets, KYC with NADRA sim, cards with controls and 3-D Secure, risk cases and STRs | `W4-*`, `test/services/w4/*` |
| **W5 UI/UX** | Three persona shells, ⌘K palette with intents, design tokens with light and dark themes, an accessible chart kit, keypad amount entry and hold-to-confirm, live updates. 210 page views audited before and after | `W5-*`, `W5-final/` |
| **W6 Fixes, platform, QA, final numbers** | Everything below | `W6-*`, `FINAL-benchmarks.json` |

## 2. W6: fixes (each one has a test and evidence)

| # | Problem | Fix | Proof |
|---|---|---|---|
| 1 | Statement export loaded every posting into memory: 155,646 postings took **+832 MB peak RSS** and 7.8 s (CSV), and the PDF took 22.8 s | Keyset batches of 2,000 (`id > last`, index `(account_id, id)`) read with `pluck`, sent as an Enumerator response body (streamed, first byte after 43 ms). `StatementPdf#each_chunk` writes the PDF page by page: the page tree is computed from one aggregate query, and xref offsets are counted as the bytes go out. The CSV-injection guard now also covers TAB and CR | `W6-statement-stream.txt`; `test/integration/w6_statement_test.rb` (multi-batch running balance, valid xref offsets, injection guard) |
| 2 | `Chain::Stats` counted legs with sequential scans (74k rows, about 70 ms per call, run by every poller) | Partial index `index_chain_settlements_not_confirmed` (built `CONCURRENTLY`) gives an index-only scan; the stats are computed at most once per 2 s across all processes (Solid Cache) | `W6-chain-stats-explain.txt` (14–15 ms seq scan → 0.07 ms index-only); `w6_fixes_test.rb` |
| 3 | Merchant revenue was grouped by the UTC day, so a 00:30 PKT payment landed on the previous day | Grouped by `(succeeded_at AT TIME ZONE 'UTC' AT TIME ZONE 'Asia/Karachi')::date`. The ops risk heat-map uses the same conversion and is now labelled PKT | `w6_fixes_test.rb` (00:30, 04:59 and 05:01 PKT all count on the right day) |
| 4 | The relayer and the `ChainSweepJob` safety net settled the same due payments and waited on each other's merchant-balance locks | The sweep (`InstantSettlementService.sweep!`) only takes payments due longer than `SWEEP_GRACE` (15 s), and only while a relayer holds the leader lock (`Chain::Relayer.leader_alive?`, read from `pg_locks`; with no relayer there is no grace). It takes merchant locks **without waiting** (`FOR UPDATE SKIP LOCKED` on the balance rows + `pg_try_advisory_xact_lock` on the hot pending account) and skips busy merchants. Two real bugs were found while testing this: a cached `false` from the query cache (fixed with `uncached`), and a deadlock when a brand-new merchant's balance accounts were created inside the batch transaction (fixed: accounts are created before the batch) | `test/services/w6_sweep_test.rb`: grace window, busy rows, busy advisory lock, and a 3-thread race over 45 payments (each settled exactly once, none lost, verifier green). Lock waits under load: see §5 |
| 5 | The spending donut's centre amount overflowed the ring | `chart_controller#fit`: the label is measured (`getComputedTextLength`) against the hole. If the full amount does not fit, a compact form is used (`Rs 35.9k`, `rs_compact`, rounded down so it never overstates money), then a smaller font. Gauges with amounts (credit) work the same way | `W6-ui/` screenshots at 1440/1024/390, light and dark; `rs_compact` test |
| 6 | W1's SSRF guard had disabled the seeded live webhook endpoint (banksim, http) | The guard is unchanged: a live endpoint can never point at an internal host. Webhooks now follow the Stripe model: endpoints and deliveries are **per mode**, the sandbox bank's receiver is the Sandbox endpoint, and the Live page explains why. Endpoints can be removed (archived: the history is kept and nothing is sent any more). `db/seeds/w6_demo.rb` archives the refused live endpoint | `W6-webhook-demo.txt`; `test/integration/w6_webhooks_test.rb` (per-mode listing, archive, IDOR 404, live http/https-to-internal still refused) |

Found by the end-to-end run and fixed: **sign-up returned HTTP 500** for the second person who left CNIC
empty. `""` is encrypted deterministically to one fixed value, which collided on the unique index. Blank
CNIC and phone are now NULL (`normalizes`), uniqueness is validated, and the race is rescued. There is a
test, and the data fix is in `w6_demo.rb`. **The Live webhooks page hit the statement timeout** under load: the
"latest 20 deliveries" query walked all 158k sandbox deliveries to find 9 live ones. It is now looked
up by endpoint id with a new `(webhook_endpoint_id, id)` index (migration `20261220060004`, built
concurrently, replaces the single-column one). Also fixed: Turbo's cancelled fetches (`AbortError`) no longer
reach the console, and `/favicon.ico` exists.

## 3. W6: security additions

* **WebSockets follow the session.** `ApplicationCable::Connection` identifies a connection by
  user **and** session. It refuses missing, idle-expired (15 min), absolute-expired (12 h) and
  2FA-pending sessions. `Session#after_destroy_commit` calls
  `remote_connections.where(current_user:, current_session:).disconnect`, so revoking a session,
  "sign out everywhere" or closing the account drops that session's open sockets on every cable
  server. `FinancialOpsJob session_reaper` runs every minute and ends sessions that expired while a
  socket was still open. Tests: `test/channels/connection_test.rb`.
* **TOTP replay race.** `User#verify_totp!` used to check and then update. `test/models/totp_race_test.rb`
  re-runs that old pattern with 8 real threads and a barrier, and the same code was accepted more than
  once. The method is now a single conditional `UPDATE … WHERE last_totp_step IS NULL OR last_totp_step < step`,
  and under the same burst exactly 1 of 8 succeeds.
* **Authorization policies (Pundit).** `app/policies`, deny by default. `BizPolicy` and `OpsPolicy`
  replace `require_merchant!` and `require_ops!`. `MerchantOwnedPolicy` (+ `Scope`) covers payments,
  disputes, links, invoices, plans, subscriptions, API keys, webhook endpoints and test clocks: every
  merchant lookup by id goes through `policy_scope`. `TransferPolicy`, `SplitBillPolicy` and
  `PaymentRequestPolicy` cover the customer side (you cannot pay your own request, and only the
  addressed payer can decline). `OpsApprovalPolicy` enforces four eyes, and `RiskCasePolicy` stops ops
  acting on a case about themselves. The Biz and Ops base controllers run `verify_authorized` after
  every action. Someone else's record answers 404. Tests: `test/policies/policies_test.rb`.
* **Crypto-shredding.** Each user gets their own AES-256 data key. It comes from the vault's transit
  engine and is stored only wrapped by the non-exportable KEK `qasidpay-pii` (`PiiVault`). KYC identity
  (name, father's name, CNIC, date of birth, address, occupation, source of funds) is sealed with that
  key and is no longer stored in the plain columns. Older rows were re-sealed by `w6_demo.rb`. **Account
  closure** is on the Security page and needs the password. It is refused while any balance is non-zero,
  for merchant owners, and while card holds are open. It closes cards, revokes mandates, removes sessions,
  passkeys and devices, and refuses later sign-ins. After the AML retention period (`PII_RETENTION_DAYS`,
  default 5 years, FATF R.11), `pii_shred` deletes the wrapped key and replaces the lookup columns with
  tombstones. Every sealed copy, backups included, is then unreadable. The ledger is untouched and
  `LedgerVerifier` stays green (test `w6_platform_test.rb`).

## 4. W6: platform features

* **Structured events (Rails 8.1 `Rails.event`).** The subscriber only writes QasidPay's own events
  (`ledger.`, `payment.`, `audit.`). Rails 8.1's framework events (`action_controller.*`, two per request
  including params) are left out. `StructuredEvents.emit` fires after commit only
  (never for rolled-back money). It covers `ledger.entry_posted` (kind, reference and debits per
  currency), `payment.succeeded`, and every audited security or ops action (`audit.<action>`, ids only).
  `JsonLogSubscriber` writes one JSON line per event with the request id and the trace and span ids.
  There is no PII in payloads, and a test checks this.
* **OpenTelemetry tracing.** The SDK plus Rack, PG (every SQL round trip, obfuscated), Net::HTTP and
  Active Job instrumentation, exported over OTLP/HTTP to **Jaeger v2** (compose service `jaeger`:
  in-memory, at most 20k traces, 384 MB limit, read-only; UI http://localhost:16686). The Rails and
  Active Record instrumentations were measured and dropped, because they wrap every model call: on the
  300/s smoke bench p95 was about 2× worse with them, with dropped iterations (A/B in `W6-otel-ab.txt`).
  Sampling is
  parent-based, 5 % of new traces, and every request with a sampled `traceparent`. The relayer and jobs
  never start root traces. They **continue** a payment's trace from the `trace_context` stored on the
  row. That is the standard outbox and messaging pattern, because NOTIFY and the outbox carry no headers.
  `python3 script/perf/trace_payment.py` → `W6-trace-payment.txt` shows one payment as a single trace
  of 106 spans across **qasidpay-web → qasidpay-relayer (instant_settlement.settle) → qasidpay-jobs
  (webhook.deliver → POST to the merchant)**.
* **PWA.** `/manifest.json` (standalone, 192/512/maskable icons, shortcuts) and `/service-worker.js`.
  The service worker precaches only `/offline.html` and its icons. Navigations always go to the
  network, the offline page is the only fallback, and pages, API and money are never cached. It is
  registered by `pwa_controller.js`, so the strict CSP is unchanged. Test: `w6_platform_test.rb`.
* **Property-based ledger tests.** `test/services/ledger_property_test.rb` is a seeded generator of
  random sequences: top-ups, transfers, payments to a daily merchant and an instant-settlement merchant,
  partial and full refunds, settlement runs, FX both ways, and pot moves. It includes operations that
  must be refused. After each sequence it asserts trial balance overall and per currency, zero balance
  drift, PKR and FX safeguarding, instant-settlement linkage, no ghost records and no negative wallets.
  A failing sequence is shrunk to a minimal one and printed with its seed; a self-test with a planted
  bug proves the shrinker works. ci runs 25 sequences × 30 operations (`PROP_RUNS`, `PROP_OPS` and
  `SEED` to replay).
* **Kamal 2.** `config/deploy.yml` defines roles web/jobs/relayer (one relayer, signer key mounted
  read-only), kamal-proxy behind Caddy, and accessories db, pgbouncer, redis, vault, jaeger and 4 Besu
  nodes. No application secrets go through Kamal: each container reads the vault with its own AppRole
  file. A pre-deploy hook runs migrations with the **migrator** AppRole. `.kamal/secrets` holds only the
  registry and bootstrap values, which are taken from the vault. Validated with
  `bundle exec kamal config` (exit 0, `W6-kamal-config.txt`). There are no real servers.

## 5. Final numbers

**Read this first.** The official throughput and latency numbers are W3's quiet-host runs (macOS 1-min
load low, nothing else running). W6 did not change the hot request paths: the P2P transfer and payment
code is the same, plus tracing whose cost is measured below. Both W6 full-suite runs happened while the
owner's Remotion render was using about 7 host cores (macOS load 11–30 during the runs). The load is
recorded before and after every scenario in `docs/evidence/W6-final-load.txt`, and the k6 output is in
`W3-W6final-*` and `W3-W6final2-*`. Correctness results (exactly-once, double spend, throttle) do not
depend on load and are final. The host never became quiet again before the end of W6, so
`bin/perf-check` fails against its quiet-host reference: at load 11 it measured p95 1,347 ms with 204
dropped iterations. That is host contention, not a code regression; re-run it on a quiet host with the
command in §7.

| Metric | Before the upgrade (W3 baseline, after W1+W2) | Official (quiet host, W3 final) | W6 run (busy host, load at start) |
|---|---|---|---|
| P2P constant 450/s, 60 s | p95 3.0 s, 3,210 dropped | **450 req/s, p50 16 ms, p95 44.5 ms, 0 dropped** | – |
| P2P ramp 50→450/s | 186 req/s, p95 3.84 s | 287 req/s, p95 22 ms, 0 dropped | 174 req/s, p95 3.5 s (load 5.2 → 13) |
| Double spend (50 × Rs 100 from Rs 500) | 5 ok / 45 NSF | **5 ok / 45 NSF**, p95 194 ms | **5 ok / 45 NSF** (exact), p95 489 ms |
| Idempotency storm (50 × same key) | (bench bug) | **1 transfer** (1 × 201, 49 × 409) | **1 transfer** (49 × 409), p95 322 ms |
| Throttle 50/s per key | – | 550 allowed / 1,451 × 429 | exact again (73 % × 429), p95 110 ms |
| Hot merchant 100 payments/s | – | p50 48 ms, p95 272 ms | – |
| Instant settlement 100/s: ledger / chain finality p95 | 10.0 s / 10.8 s | **1.22 s / 2.40 s** | ran at load 5.4 → 19 (`W3-W6final2-instant_settlement.json`) |
| Settler throughput | 103/s | **166/s** | – |
| Hot-account balance (113,868 postings) | 38.7 ms | **0.2 ms** | – |
| Background jobs per payment | 3 | **0** | 0 |
| **Statement export, 155,646 postings** (W6 #1) | +832 MB peak RSS, 7.75 s, first byte at 7.7 s | – | **+130 MB, 4.9 s, first byte 43 ms** (CSV); PDF 22.8 s → 13.8 s, +353 → +91 MB (at load 21) |
| **Chain::Stats** (W6 #2) | open/failed counts 14–15 ms seq scans; ~70 ms per call, every poller | – | **0.07 ms** index-only; ≤ 1 computation per 2 s for all processes (cached 2 ms); finality percentiles 37 ms → **0.5 ms** |
| **Relayer vs sweep lock waits** (W6 #4) | ~400 `still waiting` lines under load (orchestrator's measurement) | – | **0–1 per scenario** (`pg_lock_wait_lines`, 12 scenario runs in `FINAL-benchmarks.json`) |
| Tracing cost (300/s smoke, A/B) | – | – | full Rails+AR instrumentation: p95 710–862 ms, 154 dropped vs off 272–422 ms → trimmed to Rack+PG+HTTP+Job: on 263–574 ms vs off 243–362 ms (`W6-otel-ab.txt`) |
| Tests | 96 (W1) | – | **214 runs, 0 failures; Brakeman 0** (`W6-ci.txt`; the last full run hit 4 chain-dev timeouts at load 22, and those files were re-run green after restarting the node) |
| LedgerVerifier | green | green | **15/15 test + 15/15 live** (`W6-verifier.txt`) |
| Security scan | – | – | **PASS**: bundler-audit clean, Trivy image 0 HIGH/CRITICAL fixable + 0 secrets, config 0 (`W6-security-scan.txt`; Trivy timeout raised to 30 min for busy hosts) |
| Chain resilience drill | 1-down continues, 2-down halts, catch-up with 0 duplicates (W2) | – | **re-run at load 58: same outcome.** 1 down: finality p50 0.9 s. 2 down: halt, ledger settled 5/5 at once, receipts queued. Finalizing again 88 s after restart. 0 duplicate refs/anchors, AnchorCheck ok (`W6-chain-resilience.txt`) |
| Real-browser E2E | – | – | **43/43 steps**, 0 CSP/5xx (`W6-e2e/W6-e2e.txt`) |

Machine-readable: `docs/evidence/FINAL-benchmarks.json`.

## 6. End-to-end QA in a real browser

`docs/evidence/W6-e2e.js` drives the real UI with puppeteer-core and system Chrome. It runs five
browsers (new customer, Bilal, Hamza, ops, ops2), submits forms with Turbo off so every step is a
real navigation, and records console errors, page errors, CSP violations and HTTP ≥ 500. Output:
`docs/evidence/W6-e2e/W6-e2e.txt`, `W6-e2e-report.json` and screenshots.

* **Customer:** sign up → Sandbox → KYC (NADRA sim) → ops maker requests the tier change → ops2 approves
  → add money through the chaos bank (async signed callback) → send to Bilal → request money, which
  Bilal pays → split a bill → receive QR → scan-to-pay a merchant QR → issue a virtual card → card
  authorisation → capture → a Rs 2,500 payment link paid by card triggers 3-D Secure, and the code
  approves it → firm FX quote → convert → bill inquiry → pay the bill → pot create, deposit, withdraw.
* **Merchant:** create a link → customer pays from the wallet → the payment shows on the dashboard → the
  instant-settlement receipt is **final** on QasidChain → explorer → refund → the customer disputes a
  second payment → the merchant submits `winning_evidence` → payout → webhooks per mode (Sandbox lists
  banksim; Live explains why there is none).
* **Ops:** work a risk case → ledger verify (all green) → chain audit → maker-checker: the requester's
  own approval is refused (the request stays pending; ops2 rejects it).

Bugs the runs found and W6 fixed: **sign-up HTTP 500** (empty CNIC, see §2); Turbo `AbortError`
reaching the console; missing `/favicon.ico` (404). Last result (host load ~17): **43/43 steps passed**. The only logged error is the deliberate probe in which
the maker tries to approve their own request; `OpsApprovalPolicy` answers it with 404 and the request stays
pending. 0 CSP violations, 0 HTTP 5xx. The chart check
(`W5-shoot.js`, now with a "chart centre label fits" check) ran on wallet, insights, credit, pots,
styleguide, merchant dashboard and ops console at 1440/1024/390 in light and dark: **42 views, 0 label
overflows, 0 console/CSP errors, 0 horizontal scroll** (`docs/evidence/W6-ui/`).

## 7. How to run everything

```sh
# stack
docker compose up -d                                   # https://localhost:8443 · bank http://localhost:4000 · traces http://localhost:16686
bin/dlock docker compose run --rm migrate              # schema changes (migrator AppRole)
docker compose exec -T web sh -c 'cat > /tmp/d.rb && bin/rails runner /tmp/d.rb' < db/seeds/w6_demo.rb   # idempotent demo fixes

# quality gates
bin/dlock docker compose --profile tools build ci && bin/dlock docker compose --profile tools run --rm ci   # tests + Brakeman (0 warnings)
bin/dlock bin/security-scan                            # bundler-audit + Trivy (image, secrets, config)
docker compose exec -T web bin/rails runner 'r = LedgerVerifier.call(mode: "live"); puts r.checks'   # and mode: "test"

# performance
bin/dlock bin/perf-check                               # 300/s smoke vs docs/evidence/W3-perf-reference.json + query budgets
bin/dlock script/perf/bench_suite.sh final             # full k6 suite with fresh fixtures, top queries, CPU samples
docker compose exec -T web sh -c 'cat > /tmp/b.rb && bin/rails runner /tmp/b.rb' < script/perf/statement_export_bench.rb
chain/bin/resilience                                   # 1-down / 2-down validator drill

# observability + QA
python3 script/perf/trace_payment.py                   # one traced payment across web -> relayer -> jobs
NODE_PATH=<puppeteer-core>/node_modules node docs/evidence/W6-e2e.js docs/evidence/W6-e2e
node docs/evidence/W5-shoot.js <outDir> <prefix> 1440,1024,390 [regex] [light|dark]
docker run --rm -v "$PWD:/app:ro" -w /app -e HOME=/tmp qasidpay-ci bundle exec kamal config --version=dry-run
```

## 8. Renamed or changed code the course quotes

| Was | Now |
|---|---|
| `def settle_batch!(ids)` (instant_settlement_service.rb) | `def settle_batch!(ids, skip_busy: false)`; new: `sweep!`, `try_lock_merchant_balances!`, `ensure_merchant_accounts!`, `SWEEP_GRACE`; `settle_due!` gained `older_than:` / `skip_busy:` |
| `ChainSweepJob#perform` called `settle_due!(limit: 2_000)` | calls `InstantSettlementService.sweep!(limit: 2_000)` |
| `StatementsController#show` (one method, `rows.each`) | `show` → `stream_csv` / `stream_pdf` / `each_batch` (same `safe` guard) |
| `StatementPdf.new(title, subtitle, columns, rows, summary)` + private `paginate` | `StatementPdf.new(title:, subtitle:, columns:, summary:)` + `#each_chunk(rows, total)`; `StatementPdf.render(...)` unchanged |
| `Chain::Stats.current` computed every call | `current` = 2 s shared cache around the new `compute`; new `open_and_failed` |
| `MerchantStats` key `merchant_stats/v1`, `group("date(succeeded_at)")` | key `v2`, local-day grouping |
| `ApplicationCable::Connection#set_current_user` | `#find_live_session` (identified_by `current_user, current_session`) |
| `Biz::BaseController before_action :require_merchant!` / `Ops::BaseController :require_ops!` | `authorize :biz/:ops, :access?` + `verify_authorized` (the old helpers still exist) |
| `User#verify_totp!` body | same name, atomic conditional UPDATE |
| `KycApplication` plain columns | same reader names, values sealed in `pii_sealed` |
| Ops risk heat-map buckets (UTC) | PKT |

## 9. For the agents that come next (red-team tests, mobile app)

* The tree is consistent. Every migration up to `20261220060004` is applied and mirrored in
  `db/structure.sql`. ci is green, the verifier is green, the scan passes, and the demo data is fixed
  (`db/seeds/w6_demo.rb` is idempotent).
* **Red team:** start with `test/policies` (Pundit, deny by default), `SafeHttp`, the step-up and
  idempotency paths, `PiiVault` and account closure, the WebSocket session rules
  (`test/channels`), the TOTP race test and the property-based ledger test (`SEED`/`PROP_RUNS`).
  Money invariants are guarded in the DB: balanced trigger, append-only triggers, no-overdraft CHECK,
  unique references.
* **Mobile app:** use the API (`/docs`, `/api/v1/openapi.json`; token from `POST /api/v1/auth/token`,
  `Idempotency-Key` on every money POST, dated `QasidPay-Version`). The PWA manifest and service worker
  already exist (`/manifest.json`, `/service-worker.js`). A native app must not cache balances either.
  Live updates: the Turbo Stream notification channel needs a live, 2FA-passed session; a native
  client should poll the API with `If-None-Match` (ETags exist).

## 10. Honest limits (simulated by design)

There is no real bank, card network, NADRA or FMU: they are simulated faithfully by `banksim` and the
sandbox services. Kamal is validated as a configuration only, because there are no servers. Hot-merchant
150 payments/s at p95 < 200 ms needs the settler, validators and job workers on separate machines. The
CPU floor of 77 ms per payment caps a single 10-vCPU laptop VM at about 130/s (W3 §5b).
