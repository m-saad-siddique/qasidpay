# QasidPay — rules for humans and AI agents

Wallet + payment gateway (sandbox) on Rails 8.1 / Ruby 4.0 / Postgres 17, all in Docker.

## Run
- First run: `bin/gen-secrets` then `bin/dlock bin/vault-init` (OpenBao vault: imports secrets, makes DB roles + AppRoles), then `docker compose up -d` → https://localhost:8443 (bank sim: http://localhost:4000)
- **Migrations: `bin/dlock docker compose run --rm migrate`** (rebuild the image first). web/jobs connect as `qasidpay_app` (DML only) — `docker compose exec web bin/rails db:migrate` is refused by design. New tables get DML grants automatically.
- Tests + security scan: `docker compose --profile tools run --rm ci`
- Benchmarks: `bin/bench <scenario>` (see bench/*.js); fixtures: `bench/fixtures.rb`
- Never run Rails on the host. Never point anything at a real bank.

## Money rules (non-negotiable)
1. Money moves ONLY through `Ledger.post!` (app/services/ledger.rb). Never write `balance_minor`, never UPDATE/DELETE `postings` or `journal_entries` (DB triggers will refuse anyway).
2. Amounts are Integer minor units (paisa). No Float, no BigDecimal in the ledger.
3. Every money-moving entry has a unique business `reference` — that is the last line of defence against duplicates.
4. Service methods that create rows AND post to the ledger use `transaction(requires_new: true)` (see BUG1 in docs/evidence/benchmarks.json: without it a failed post left "ghost" rows).
5. Check-then-act (limits, balances) happens AFTER taking the row lock, inside the same transaction. Lock accounts in ascending id order.
6. Hot accounts (`track_balance: false`): credits take no lock; debits use the advisory lock path in `Ledger.post!`.
7. Money-moving API endpoints require `Idempotency-Key` (`idempotent(...)` in Api::V1::BaseController).
8. Reversal = a NEW entry. History is never edited.
9. After any change to money flows: run the ci container, then `LedgerVerifier.call(mode: "test")` must be all green.

## Security rules
- Secrets only from the vault (`SecureBoot::Secrets.fetch("name")`, path secret/qasidpay/app; each container has its own AppRole + policy in deploy/openbao/policies). Never put secrets in env, compose or the image. Never read, print or commit `.env` or `.vault/`.
- PII uses `encrypts`; add new sensitive params to `filter_parameter_logging.rb`.
- No inline `<script>`/`style=` (strict CSP). New JS = a Stimulus controller.
- Brakeman must report 0 warnings at -w2. Supply chain: `bin/dlock bin/security-scan` (bundler-audit + Trivy; report in docs/evidence/W1-security-scan.txt).
- Key rotation: `bin/vault-init rotate-ar-key | rotate-bank-secret | rotate-transit | rotate-approle <role>` (runbook: docs/upgrade/W1-security.md §6). Vault audit device is declared in deploy/openbao/qasidpay.hcl — declare it once only (a duplicate stops the vault serving).

## QasidChain (W2 — docs/upgrade/W2-chain.md)
- 4 Besu QBFT validators + `chain-relayer` (chain/compose.yaml, included from compose.yaml). The ledger is the book of record; the chain only holds anchors + settlement receipts. **The ledger never waits for the chain.**
- Only `chain-relayer` holds the signer key (file `CHAIN_SIGNER_KEY_FILE`). Chain writes go through the outbox (`chain_settlements`, `chain_anchors`) → `Chain::Submitter` (nonce under advisory lock, signed tx stored before broadcast). Never send txs from web/jobs.
- Instant merchants (`settlement_speed: "instant"`): `InstantSettlementService` posts the settlement; refunds go through `InstantSettlementService.post_refund!`.
- Contracts: edit chain/contracts/*.sol, then `chain/bin/compile` (commit chain/build/). Tests need `docker compose up -d chain-dev`.
- Drills/metrics: `chain/bin/resilience`, `chain/bin/measure <since> <name>`, `bin/bench instant_settlement`.

## Performance (W3 — docs/upgrade/W3-performance.md)
- web + jobs reach Postgres through **PgBouncer (transaction pooling, `pgbouncer:6432`)**. Never use session state through it: no `SET` (timeouts live on the DB role), no session advisory locks (only `pg_advisory_xact_lock`), no `LISTEN`. Anything that needs a session (migrations, chain-relayer) connects to `db:5432` directly.
- Hot accounts read their balance as checkpoint + tail (`BalanceCheckpoint`; boundary = transaction-id horizon, never posting id/time). `postings.txid` is set by a trigger; `balance_checkpoints` is append-only and verifier-checked.
- New pages/lists: preload associations; `test/integration/query_budget_test.rb` fails on N+1 or a blown query budget. Add new key pages there.
- Dashboard aggregates go through cached read models (`MerchantStats`, `OpsStats`); money decisions never read a cache (hot balances are `uncached`).
- Profile/measure: `bin/dlock script/perf/bench_suite.sh <label>`, `script/perf/profile_transfer.rb` (Vernier), `script/perf/explain_hot.sql`, `bin/dlock script/perf/puma_matrix.sh`. Regression guard: `bin/dlock bin/perf-check` (smoke bench vs `docs/evidence/W3-perf-reference.json` + query budgets).
- No background job per payment: webhooks + live notifications go through the outbox (`Event.emit!` / `Notification.notify!` only INSERT; `OutboxJob` sweeps in batches, `WebhookEndpointJob` delivers in order per object). Never `perform_later` per event/notification in a request.
- Row locks on `users`/`merchants`: use `lock!("FOR NO KEY UPDATE")` — `FOR UPDATE` conflicts with the FK locks every insert takes (deadlock fixed in `RiskCasesService.attach!`).
- Puma: 8 workers × 5 threads, YJIT (measured; `RUBY_JIT`, `WEB_CONCURRENCY`, `WEB_THREADS` to re-measure). `synchronous_commit` stays on (money).

## Advanced financial features (W4 — docs/upgrade/W4-features.md)
- Each service's header comment lists its ledger entries + references; keep it true when you change the flow. Chart of accounts additions live in `Books` (auth/dispute holds, reserves, pots, per-currency wallets/trust/FX).
- Multi-currency: an entry must balance **per currency**; foreign money we owe is safeguarded per currency (`bank:trust:<mode>:<CUR>`). `Account.liabilities_minor` is PKR only; `Books.liabilities(mode, cur)` for the others.
- Races are guarded in the DB too (link use cap, one open dispute, one invoice per period, one standing-order run per date). Add a DB guard + a real-thread test in `test/services/w4/concurrency_test.rb` for any new check-then-act.
- 3-D Secure is enforced in `PaymentsService.confirm!` (not only in controllers). Mandates are created only by the customer's consent. Freezing (`RiskCasesService`) blocks money out, never money in.
- Web money-out forms: `step_up_ok?` + `run_once` (ApplicationController), and W8's behaviour score via `money_out_context` (pass it into the service, score under the payer's lock, return refusals out of the savepoint; table of scored / deliberately unscored paths in docs/upgrade/W8-redteam.md). API: `idempotent { service_result { ... } }`, `paginate`, `expand?`; new endpoints go into `ApiSpec::OPS` (a test checks they are routed).
- Periodic work = a `FinancialOpsJob` task + a `config/recurring.yml` entry. Sandbox demo: `bin/rails runner db/seeds/w4_demo.rb` (idempotent).

## UI (W5 — docs/upgrade/W5-ui.md, live guide at /styleguide)
- Three shells picked by `UiHelper#ui_area` (customer / merchant `biz/*` / ops `ops/*`); ≤ 7 sidebar items each (`UiHelper::NAV`, phones: `TABBAR`). New pages go into a hub (`/move`, `/more`) or a section's `subnav` tabs, not into the sidebar; add them to `palette_commands` too.
- Use tokens only (`var(--surface)`, `--ink-3`, `--pos` …; light/dark come from `light-dark()`), never hex in views. Icons: `icon("name")` from `app/assets/images/icons.svg` — no emoji as icons.
- Every page starts with `page_header(title, sub, back:)`; one primary button whose label names the outcome. Amounts: `shared/_amount_field` + `amount` controller; money stays server-confirmed (no optimistic balances) — live updates reload `turbo-frame[data-live-refresh]`.
- Charts: `chart-box` + `chart_controller` with a `chart_table` for screen readers. Every input needs a label (visible or `sr-only`). Phones: no horizontal scroll at 390 px; wide tables get `table.rtable`.
- Evidence/regression: `docs/evidence/W5-shoot.js` (all routes × widths, CSP/overflow/a11y/LCP/CLS checks) and `test/integration/w5_ui_test.rb`.

## Skills in this repo
- `ledger-change` — checklist for any change that touches money
- `fintech-security-review` — threat-model + OWASP pass before merging
- `benchmark` — run and compare the k6 scenarios

## Final hardening + platform (W6 — docs/upgrade/FINAL-report.md)
- Big exports stream: keyset batches + `pluck` + an Enumerator body (`StatementsController`, `StatementPdf#each_chunk`). Never load a whole history into memory.
- Charts/aggregates group by day in the app time zone (`AT TIME ZONE 'UTC' AT TIME ZONE 'Asia/Karachi'`), never `date(col)` (UTC).
- The chain safety net (`InstantSettlementService.sweep!`) only takes payments due longer than `SWEEP_GRACE` and skips merchants whose locks are busy (`try_lock_*`, never waits). Raw lock-probe SQL (`pg_try_advisory_xact_lock`, `pg_locks`) must run `uncached` - the query cache is on in jobs/tests.
- Authorization = Pundit policies in `app/policies` (deny by default). Biz/Ops base controllers `verify_authorized`; record lookups use `policy_scope(Model)`; new merchant-owned models get a `MerchantOwnedPolicy` subclass.
- Structured events: `StructuredEvents.emit(name, **ids_and_amounts)` (after commit, JSON log line with trace id). No PII in payloads.
- Tracing: OpenTelemetry -> Jaeger (http://localhost:16686). Work finished in another process continues the trace via a stored `trace_context` (`Tracing.with_parent`). `python3 script/perf/trace_payment.py` shows one payment across web -> relayer -> jobs.
- WebSockets are identified by user + session; destroying a session drops its sockets; `session_reaper` (every minute) ends expired ones. TOTP codes are consumed with an atomic conditional UPDATE.
- PII: KYC identity is sealed per user (`PiiVault`, transit key `qasidpay-pii`); account closure (`AccountClosureService`) + `pii_shred` after `PII_RETENTION_DAYS` crypto-shreds it; the ledger is never touched.
- PWA: `/manifest.json`, `/service-worker.js` (precaches only `/offline.html`; never caches pages, API or money). Deploy config: `config/deploy.yml` (Kamal 2), validate with `bundle exec kamal config --version=x` in the ci image.
- E2E: `NODE_PATH=<puppeteer-core> node docs/evidence/W6-e2e.js docs/evidence/W6-e2e`; property-based ledger tests: `test/services/ledger_property_test.rb` (`SEED=`, `PROP_RUNS=`, `PROP_OPS=`).

## Mobile API (W12 — mobile/docs/PROTOCOL.md, docs/upgrade/W12-mobile.md)
- `/api/v1/mobile/*` (`Api::V1::Mobile::BaseController`): every call except config/auth/enroll is a **signed request** (QP-SIG-1: method, path+query, body SHA-256, timestamp ±60 s, nonce, device id, access-token hash; ES256 by the device's hardware key) + a 5-min `qpat_` token bound to the device and its token family. Never add an unsigned money/data endpoint there.
- Money-out goes through `money_out_guard!` BEFORE `idempotent(...)`: risk `high` → 403, new-device cool-off, `QP-Presence-Signature` (biometric key over the same canonical string) above `User::STEP_UP_THRESHOLD` or while risk is `medium`. Card reveal/unfreeze/raising limits, revoking another device and KYC always need presence.
- Every mobile money-out passes `risk_context` (`Mobile::MoneyOutRisk`: the device stands in for the web session) into the service so `BehaviourRisk` scores it under the payer's lock; map refusals with `risk_answer`: step-up → 403 `presence_required` returned as `Idempotency::NOT_STORED` (the retry with the same key + presence runs), block → 403 `risk_blocked` (stored). Shop payments use `RiskEngine.assess_merchant_payment` inside `Mobile::MoneyOutRisk.serialize!`.
- Refresh tokens rotate (`Mobile::TokenService`); a reused one revokes the device + family. The only non-revoking reuse is the device's own race (409 `refresh_conflict`: < `RACE_GRACE`, successor unused, ≤ `RACE_MAX_LOSERS` per token); a live refresh token sent with an unknown device or a foreign signature also revokes (PROTOCOL §3 table). Mobile controllers are exempt from `ApiParamGuard`: shape-check nested params yourself (e.g. passkey `credential_json`), never let them reach a 5xx. Client integrity signals may only raise risk (`Mobile::RiskPolicy`). Attestation: `MOBILE_ATTESTATION=sandbox|real`.
- Mobile responses are `no-store` (ETag endpoints `no-cache, private`); the app never caches balances. Pushes come from `MobilePushJob` (batched sweep, no job per notification; real FCM/APNs payloads carry no PII).
- KYC biometrics: only hashes + verdicts are stored (`kyc_applications.bvs_*`), never images. Tests: `test/integration/w12_*`, `test/services/w12/*` (software-key client in `test/support/mobile_test_client.rb`).

## Red team + defence layers (W8 — docs/upgrade/W8-redteam.md, area docs in docs/upgrade/W8-parts/)
- `bin/redteam list|<suite>|all|report`: attacks run from the `redteam*` attacker boxes (no secrets); evidence `docs/evidence/W8-redteam-<suite>.*`. Ledger invariants (`redteam/checks/invariants.rb`, LedgerVerifier test+live) run after every suite and must stay green. Red-team personas are `rt-*@redteam.test` in the sandbox book only.
- Red-team harness rules: `redteam/fixtures.rb` resets Rack::Attack, BotGuard AND Rails `rate_limit` counters (Solid Cache `rate-limit:` keys) before every suite; a 429/503 is "not asked" - retry after Retry-After, never score it; while MoneyOutFreeze #1 is active the money-out races (ds-09, mr-01, ly-b02/d01/d02) SKIP and are proven in ci; `redteam/ci/layers.rb` must truncate the ci test DB after its tamper drills (`test/services/w8/redteam_harness_test.rb`).
- `MoneyOutFreeze`: `LedgerMonitor` freezes money-out of a book when an invariant breaks. Clearing needs TWO different real ops people at `/ops/approvals` → "Safety stops". Agents never clear a freeze (one agent playing both ops defeats four-eyes).
- Every journal entry gets a `LedgerAudit` record in the same transaction (guarded by `LayersSchema.ready?`; only a completed negative check is cached). `LedgerAudit.backfill!` is an ops repair after investigation, never automatic. Scripts that A/B the ledger roll their rounds back.
- `DualControl` holds large / structured money-out for a second approver; `MerchantBreaker` pauses a merchant's refunds/payouts on refund velocity (money in never blocked). Money-out code paths go through both.
- Egress only via the `egress` proxy (allowlist, `dmz` network); web/jobs stay internal. Postgres/PgBouncer require client certs (mTLS). Redis has ACL users (`bin/vault-init redis`, default user off) — connect via `SecureBoot::RedisUrl`.
- API params: `ApiParamGuard` (scalars only), money amounts only via `MinorUnits.parse!`, one error shape under `/api/` (`W8::ApiErrorsApp`; lock timeout → 429, DB loss → 503). Only Caddy is a trusted proxy (`w8_trusted_proxies.rb`).
- Bots: `BotGuard`, `PowGate`, `BehaviourRisk` (block ≥ 75, step-up ≥ 40), honeytokens and canary accounts; `BOT_DEFENCES=on|off`. Benches use `BENCH_PREFIX` pools of aged users and ring payees so the behaviour score does not block them; never weaken a defence to make a bench pass.
- Load shedding: `W8::LoadShedder` (first middleware) answers 503 + Retry-After before any app code when a request queued too long (`X-Request-Start` from Caddy), the listener's accept queue or a worker's backlog is too deep (`LOAD_SHED_*`). Shed requests ran nothing, so clients retry with the same Idempotency-Key. App containers run with `init: true` so a crash restarts them; in drills crash processes inside the container (`docker kill` is a manual stop and never restarts). Recurring jobs skip missed ticks (`W8::RecurringNoCatchUp`), so they must stay idempotent sweepers.
