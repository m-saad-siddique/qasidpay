# W8 — Red team: adversarial testing and new defence layers

Every attack is a script in `redteam/` that runs from an **attacker box** (compose service
`redteam`: on the internal + edge networks, no vault AppRole, no secrets, no DB credentials).
After every suite the ground truth is checked inside the app: `LedgerVerifier` (test + live),
trial balance per currency, safeguarding, duplicate references, negative wallets.

```sh
bin/redteam list          # suites
bin/redteam <suite>       # run one: evidence -> docs/evidence/W8-redteam-<suite>.{json,txt}
bin/redteam all           # every suite
bin/redteam report        # rebuild the scoreboard below + docs/evidence/W8-redteam-summary.json
```

PASS = the defence held. FAIL = the attack worked (each FAIL was fixed and has a regression
test, see the per-area sections). ERROR = harness problem. SKIP = target does not exist.

## Scoreboard

<!-- scoreboard:start -->
| Suite | Attacks | PASS | FAIL | ERROR | SKIP | Ledger invariants after | Oracle | Host load (before → after) | Last run |
|---|---|---|---|---|---|---|---|---|---|
| `appsec` | 50 | 50 | 0 | 0 | 0 | ✅ | ✅ | 7.66 → 5.77 | 2026-12-22T06:41:03Z |
| `authz` | 20 | 20 | 0 | 0 | 0 | ✅ | ✅ | 14.02 → 9.37 | 2026-12-22T08:27:49Z |
| `bots` | 28 | 28 | 0 | 0 | 0 | ✅ | ✅ | 29.07 → 38.04 | 2026-12-22T11:35:25Z |
| `chain` | 17 | 17 | 0 | 0 | 0 | ✅ | ✅ | 6.34 → 26.49 | 2026-12-22T06:48:55Z |
| `chain_exposure` | 3 | 3 | 0 | 0 | 0 | ✅ | – | 26.93 → 14.65 | 2026-12-22T06:50:53Z |
| `fuzz` | 6 | 6 | 0 | 0 | 0 | ✅ | ✅ | 14.65 → 6.60 | 2026-12-22T06:53:18Z |
| `layers` | 43 | 40 | 0 | 0 | 3 | ✅ | ✅ | 17.88 → 12.09 | 2026-12-22T07:20:06Z |
| `layers-egress-try` | 11 | 11 | 0 | 0 | 0 | – | – | – | 2026-12-21T00:38:38Z |
| `load_chaos` | 19 | 19 | 0 | 0 | 0 | ✅ | ✅ | 5.23 → 38.92 | 2026-12-22T06:38:58Z |
| `money` | 59 | 55 | 0 | 0 | 4 | ✅ | ✅ | 6.80 → 8.07 | 2026-12-22T07:08:54Z |
| `smoke` | 7 | 7 | 0 | 0 | 0 | ✅ | – | 5.95 → 8.00 | 2026-12-22T06:56:58Z |
| **all** | **263** | **256** | **0** | **0** | **7** | ✅ | | | |

Open FAIL/ERROR: none
<!-- scoreboard:end -->

The scoreboard counts every suite once (the newest run wins). `load_chaos` is the load area's
record of its soak / spike / chaos drills: its FAIL rows are the runs **before** the fixes
ld-13…ld-16 (below). Each row names the fix in its evidence (`fixed_by`), and the re-runs on
the fixed build are in "Final verification".

## How the harness works

| piece | role |
|---|---|
| `bin/redteam <suite>` | (1) fixtures (`redteam/fixtures.rb`: personas `rt-*@redteam.test`, password `redteam-pass-2026`, sandbox book, balances via `Ledger.post!`); (2) `redteam/checks/<suite>.pre.rb` inside web (extra setup, it emits JSON the suite reads); (3) optional `redteam/ci/<suite>.rb` under `bin/dlock`; (4) the suite, in the service named by its `# rt-service:` line (`redteam`, `redteam-chain`, `redteam-bots`); (5) the oracle `redteam/checks/<suite>.rb` (DB ground truth for every attack); (6) `redteam/checks/invariants.rb`; (7) the report |
| `redteam/lib/rt.rb` | `RT::Suite#attack(id, category:, technique:, expected:, fix:)`: the block returns truthy = PASS, `:skip` = SKIP, raise = ERROR. `RT.parallel(n)` (threads behind a barrier, so all N requests leave together). `RT::Client` (cookie jar, CSRF token, `login!`, `submit`, `api(verb, path, params, idem:)`, edge TLS with SNI `localhost`) |
| attacker boxes | `redteam`: the CI image with entrypoint `ruby`, on internal + edge, read-only, **no secrets, no AppRole, no DB credentials**. `redteam-chain`: + the chain network. `redteam-bots`: shares the netns of `rt-botnet` (1,024 real source addresses, so IP-based defences meet real distinct IPs, not a spoofable `X-Forwarded-For`) |
| `redteam/checks/invariants.rb` | after **every** suite: `LedgerVerifier` test + live (hash chain, trial balance per currency, safeguarding, ghosts, signed audit chain, anchors), and, since `RT_SINCE` (5 min before the suite), unbalanced entries, duplicate `(mode, reference)`, negative wallets, and that the unique reference index exists |
| `redteam/report.rb` | the scoreboard above + the attack appendix below + `docs/evidence/W8-redteam-summary.json` |

Evidence for each suite: `docs/evidence/W8-redteam-<suite>.{json,txt}` and `-oracle.json`,
`-invariants.json`, `-load.json` (host load before and after; latency was measured only when the
1-min load was below 6, and every number carries its load).

## Results by area

Each area has its own write-up with the full method, numbers and references:

| area | doc | suites | headline |
|---|---|---|---|
| Money integrity | `docs/upgrade/W8-parts/money.md` | `money` | 200-way races on every money endpoint: exact counts, 0 duplicates, 0 negative wallets. 8 real bugs fixed (amount parsing, fee rounding, velocity rule outside the lock, pot close race, unbounded refund advances, capture/void 500, lock timeout 500) |
| Application security | `docs/upgrade/W8-parts/appsec.md` | `authz`, `fuzz`, `appsec` | route-table IDOR sweep over every route × persona; 22,000-case coverage-guided fuzzer, 0 × 5xx at the end; 12 findings fixed (four-eyes bypass, sign-in with `email[]=`, XFF spoofing, open Redis, SSRF name tricks, 5xx from bad param shapes) |
| Bots and AI agents | `docs/upgrade/W8-parts/bots.md` | `bots` | 9 attacker types incl. an LLM-style agent with human timing, from 1,024 real IPs. Rs 0 moved to attackers, benign false positives 0 %. New: HMAC request signing, PoW, sign-in risk, behaviour score, EWMA flow anomalies, honeytokens, canary accounts, SOC feed |
| Blockchain | `docs/upgrade/W8-parts/chain.md` | `chain`, `chain_exposure` | crash, partition, byzantine, clock skew, key theft, replay, nonce theft, RPC/P2P DoS, chain DB tamper, settlement at 40/100/130 payments/s and with a validator killed. 7 FAILs fixed (open validator-vote RPC, flat network, pre-EIP-155 tx, rewritten block not noticed, batch poisoning, foreign nonce stall) |
| New defence layers | `docs/upgrade/W8-parts/layers-*.md` | `layers` | invariant monitor + freeze, dual control, merchant breakers, egress allowlist, DB mTLS, signed audit anchored on chain, sanctions/PEP screening, IBAN MOD-97, SBOM |
| Load / soak / spike / chaos | `docs/upgrade/W8-parts/load.md` | `load_chaos` (+ `bin/perf-check`) | exact money oracle after every drill: 0 lost, 0 doubled, 0 ghosts after 6 kills. 4 FAILs fixed (idempotency lease takeover double post, API token 401 after 15 min, audit skipped in a boot race, 500 instead of 503 when PgBouncer dies) |

## Every FAIL, its fix and its regression test

| # | found by | what worked for the attacker | fix | regression test |
|---|---|---|---|---|
| 1 | money am-02 | `amount[]=1` / `amount[x]=1` → 500 | `MinorUnits.parse!` (one strict parser for every money service) + `Api::V1::BaseController#check_money_params` → 400 `parameter_invalid` | `test/services/w8/money_amounts_test.rb`, `test/integration/w8_money_api_test.rb` |
| 2 | money am-04 | web form `1e3` sent Rs 1,000, `1_0` sent Rs 10 | `ApplicationController#parse_rupees`: regex + integer maths, no BigDecimal | `money_amounts_test.rb` |
| 3 | money am-05 | `currency=USD` moved the amount as PKR | 400 `currency_unsupported` | `w8_money_api_test.rb` |
| 4 | money rd-01 | splitting a payment into 100 pieces cut fees by 14 % | `Merchant#fee_for` = integer ceiling (sub-additive) | property test over 500 random splits (`money_amounts_test.rb`) |
| 5 | money lim-01 | 46 transfers in a minute against a 10/min velocity rule | `RiskEngine.assess_transfer` runs after the wallet locks (CLAUDE.md rule 5) | `test/services/w8/money_races_test.rb` "velocity rule holds" |
| 6 | money ds-06b | Rs 112 stuck in closed pots (close raced deposits) | `PotsService.move!` / `round_up!` lock the pot row | `money_races_test.rb` (10 rounds close vs 7 deposits) |
| 7 | money mr-01 | merchant cashes out, then refunds: Rs 14,600 advanced by us, unbounded | `InstantSettlementService::REFUND_ADVANCE_LIMIT_MINOR` (Rs 10,000), checked under the receivable lock → 402 | `money_races_test.rb` (15 parallel refunds → exactly 10) |
| 8 | money ds-07b | capture after void → 500 | `CardsController#settle_auth` rescues | `money_races_test.rb` |
| 9 | money mr-01 (run 2) | 191 × 500 from `PG::LockNotAvailable` | `rescue_from ActiveRecord::LockWaitTimeout` → 429 `lock_timeout` + `Retry-After` (same key retries safely) | `money_races_test.rb` (lock_timeout 20 ms), `w8_money_api_test.rb` |
| 10 | authz az-mc-02 | ops2 approves ops1's reversal that pays ops2's own wallet | `MakerChecker.approve!` refuses a reversal touching the approver's accounts | `test/integration/w8_appsec_authz_test.rb` |
| 11 | fuzz fz-01/02/03 (+b/c) | 107 × 500 and class names in bodies from params of the wrong shape; 900 malformed error bodies; failsafe 500 on broken multipart | `ApiParamGuard`; `W8::RackBadRequestGuard` (also inside `ShowExceptions`, eager); `W8::ApiErrorsApp` (one error shape under `/api/`) | `test/integration/w8_appsec_fuzz_test.rb` (13 regressions + coverage run) |
| 12 | fuzz fz-01d | concurrent `POST /invoices` → 500 (same number twice, retry in an aborted txn) | `Invoice.next_number` under `pg_advisory_xact_lock` | `w8_appsec_fuzz_test.rb` "invoice-number collision" |
| 13 | appsec sq-02 | sign-in with `email_address[]=victim` skipped lockout, throttles, PoW and failure counting: unlimited guesses | `SessionsController#create` accepts String credentials only | `test/integration/w8_appsec_web_test.rb` sq-02 |
| 14 | appsec rl-02 | fresh `X-Forwarded-For` per request → 0 throttled; `remote_ip` spoofable | `config/initializers/w8_trusted_proxies.rb` (only Caddy is a trusted proxy) | `w8_appsec_web_test.rb` rl-02 |
| 15 | appsec np-01 | Redis open on the internal network: reset throttles, delete blocks | Redis ACL (`bin/vault-init redis`, default user off, users `app`/`ci`), `SecureBoot::RedisUrl` | suite np-01; `test/services/w8/bots_redis_store_test.rb` runs as ACL user `ci` |
| 16 | appsec sf-01 | webhook URLs `localhost.`, `localtest.me`, `127.0.0.1.nip.io`, `%31%32%37…` stored | `SafeHttp.vet!` name rules (trailing dot, RFC 1123, internal suffixes, loopback wildcard DNS) | `w8_appsec_web_test.rb` sf-01 |
| 17 | appsec st-01 | CSV formula behind spaces/quotes/full-width `＝` | `StatementsController::FORMULA` | `w8_appsec_web_test.rb` st-01 |
| 18 | bots st-01 | BotGuard counters always read 0 in production (bare integer dropped by `read_multi`): PoW-after-failures never fired | raw counter read | `bots_redis_store_test.rb` (real Redis) |
| 19 | bots st-02 | API token endpoint did not count failed logins | `TokensController` → `BotGuard.login_failed!` | `test/integration/w8_bots_flows_test.rb` |
| 20 | bots at-02 | clean ATO planted a passkey and drained in small chunks | new-device + fresh-payee signals; a risky session cannot add payees/passkeys | `test/services/w8/bots_behaviour_test.rb` |
| 21 | bots dr-01 | no SOC alert for stuffing, naive bots or clean ATO | `credential_stuffing`, `credential_stuffing_ip`, `behaviour_step_up_repeated` alerts | `bots_pow_test.rb`, `bots_behaviour_test.rb` |
| 22 | chain ch-rpc-02 | unauthenticated `qbft_proposeValidatorVote`: 3 calls make a rogue validator | RPC auth on the validators | suite `ch-rpc-02` |
| 23 | chain ch-p2p-03 / chx-01..02 | validator RPC/P2P reachable from the shared internal network | own `chain_rpc` network | suites `chain`, `chain_exposure` |
| 24 | chain ch-rep-04 | pre-EIP-155 (replayable) tx accepted | `--strict-tx-replay-protection` | suite `ch-rep-04` |
| 25 | chain (relayer) | ledger block rewritten after its anchor confirmed: relayer kept anchoring; `reconcile!` compared the stored copy | `Anchorer#audit!` re-hashes the live block, freezes that mode | `test/services/chain/w8_relayer_attacks_test.rb` |
| 26 | chain (relayer) | one forged receipt reverted a batch; 149 innocent legs failed forever | solo retry of each leg of a reverted batch | `w8_relayer_attacks_test.rb` |
| 27 | chain (relayer) | a nonce taken outside the relayer stalled receipts and anchors silently | `reclaim_foreign_nonces!` | `w8_relayer_attacks_test.rb` |
| 28 | layers (egress) | a compromised web could reach any internet host; jobs could not deliver webhooks at all | `egress` CONNECT proxy with allowlist + `dmz` network; web/jobs internal only | `docs/evidence/W8-redteam-layers-egress-attacks.*` (ly-e01..07) |
| 29 | layers (mTLS) | Postgres `ssl=off`: a stolen password logged in from any container | TLS + client certificates (`verify-full`) on Postgres and PgBouncer | ly-t01..04; `test/services/w8/layers_*` |
| 30 | layers (IBAN) | one mistyped digit in a payee / withdrawal / `settlement_iban` went to the bank | `Iban` ISO 13616 + MOD 97-10 on every IBAN path | ly-i01..07; `test/services/w8/layers_iban_test.rb` |
| 31 | layers ly-b01 | breaker overshoot (56 refunds against a 50-refund budget) while web restarted | `LayersSchema` boot race (see 34); breaker counted inside each Idempotency transaction | `test/services/w8/layers_breaker_test.rb` "API-shaped mass refunds" (25 threads → exactly 5) |
| 32 | load ld-13 | retry after the 30 s idempotency lease expired while the first request still ran → 2 transfers for 1 key | `Idempotency`: `FOR UPDATE` + `SKIP LOCKED` takeover with a fencing token | `test/services/w8/load_idempotency_test.rb` (fails on the old file) |
| 33 | load ld-14 | API bearer token 401 from minute 15 of continuous use | `Api::V1::BaseController#authenticate_user!` → `touch_seen!` | `test/integration/w8_load_api_session_test.rb` |
| 34 | load ld-15 | 17 transfers committed with no signed audit record while web booted (`LayersSchema.ready?` cached a negative answer stamped before the check finished) | `@checked_at` stamped after the answer; only a completed negative check is cached; bounded MAC-key retry in `LedgerAudit` | `test/services/w8/load_layers_schema_test.rb` (fails on the old file), `load_audit_key_test.rb` |
| 35 | load ld-07/ld-16 | PgBouncer killed → 107 × 500 | `W8::ApiErrorsApp`: connection errors → 503 + `Retry-After` | `test/integration/w8_load_api_errors_test.rb` |
| 36 | load ld-02 | 8× spike: no load shedding, the queue (and client retries) kept latency high for > 150 s after the spike | `W8::LoadShedder` (`config/initializers/w8_load_shedding.rb`), first in the middleware stack: 503 `overloaded` + `Retry-After: 1` when a request queued longer than `LOAD_SHED_QUEUE_MS` (Caddy stamps `X-Request-Start`), the kernel accept queue of Puma's listener is deeper than `LOAD_SHED_ACCEPT_QUEUE`, or the worker's thread backlog is above `LOAD_SHED_BACKLOG`. Nothing has run, so the same Idempotency-Key retries safely | `test/integration/w8_load_shedding_test.rb` (shed money POST claims no key and the retry posts once; accept queue on a real Linux listener; forged/skewed stamps ignored) |
| 37 | load ld-04 | web SIGKILL: Docker did not restart it | `docker kill` is a manual stop (restart policies never apply; verified with a probe container). A real crash now restarts: `init: true` (tini as PID 1) on web/jobs/chain-relayer/pgbouncer, and the chaos drill crashes the processes inside the container instead of `docker kill` | `w8_load_shedding_test.rb` "app processes restart after a crash" (compose `init` + `restart`); chaos re-run below |
| 38 | full ci (chain) | tampered anchor re-queued when an RPC node answered a stale `latestHeight`: the mode's freeze could silently end | `Anchorer#reconcile!` re-queues only failed anchors whose hash still equals their ledger block | `test/services/chain/w8_relayer_attacks_test.rb` "a lagging RPC node never re-queues a tampered anchor" |
| 39 | host sleep (7 h VM pause) | Solid Queue replayed every missed tick: 560 runs/min per 5-second task, ready backlog 460, jobs + db at 4-5 cores with no traffic | `W8::RecurringNoCatchUp` (`config/initializers/w8_recurring_no_catchup.rb`): missed ticks are skipped, cron-style (every recurring job is an idempotent sweeper) | `test/services/w8/load_recurring_test.rb` |
| 40 | security-scan | app image shipped generated bench fixtures with sandbox API keys; pgbouncer image had fixable busybox/libssl3 CVEs | `.dockerignore` `/bench/*.json`; `apk upgrade` in `deploy/pgbouncer/Dockerfile`; a Trivy allow rule for the one published honeytoken decoy only (exact value + path, `deploy/trivy-secret.yaml`) | `bin/dlock bin/security-scan` → PASS |
| 41 | `bin/redteam all` | appsec's brute-force tries left the platform "under login attack", so authz's honest persona sign-ins were PoW-gated / 429 (harness leak, not an app bug) | `redteam/fixtures.rb` clears the Rack::Attack and BotGuard counters before every suite; suites that attack limits prime their own | authz re-run in `bin/redteam all` |
| 42 | load chaos2 | PgBouncer crash: 1 × 500 among 4 × 503 (`DatabaseConnectionError`: the name did not resolve while its container restarted) | `rescue_responses` matches exact class names: every connection-error class is listed → 503 | `test/integration/w8_load_api_errors_test.rb` "every database connection error class is a 503"; chaos3: 0 × 500 |
| 43 | `bin/redteam all` (run 2) | authz persona logins still bounced to `/session/new`: Rails' own `rate_limit` on `SessionsController#create` (10 / 3 min per IP) keeps its counters in **Solid Cache**, which #41 did not reset; appsec's sign-in attacks from the attacker box had used up that IP's budget (harness leak, the limit itself is correct) | `redteam/fixtures.rb` also deletes the `rate-limit:` entries in Solid Cache before every suite; the limit stays | `test/services/w8/redteam_harness_test.rb` (fixtures reset all three counter stores; the sign-in limit is still declared); authz re-run |
| 44 | authz oracle | `changed: notification` with no visible column change: the push job stamps `Notification#pushed_at` seconds after the pre-script fingerprint (delivery bookkeeping, not an attacker's change) | `pushed_at` joins the oracle's volatile columns; `read_at`/`status` stay fingerprinted | `test/services/w8/redteam_harness_test.rb` "the authz oracle ignores delivery bookkeeping"; authz oracle OK |
| 45 | money suite (run 2) | the pre-script crashed (`MoneyOutFreeze::Frozen`): its mr-01 set-up cashes a merchant out, and the sandbox book is frozen (#1, needs two humans), so every money attack ERRORed | `money.pre.rb` records `money_out_frozen` and skips the cash-out; ds-09 / mr-01 SKIP with the reason while frozen (ds-09 still fires 20 payouts and FAILs if any leaves); the oracle checks the freeze held (0 payouts, Rs 1,000 still there) | new `test/services/w8/money_races_test.rb` "parallel payouts never pay out more than the merchant has" (real threads) + the existing refund-advance test; money 55 PASS, 4 SKIP, oracle OK |
| 46 | money rd-01 / authz mobile sweep | verdicts taken from throttled replies: rd-01's seven edge calls came back without a fee (host load 13, right after a 100-request burst) and the authz mobile sweep got 20 x 429 (per-token budget) - a 429/503 is "not asked", not a rounding or authz result | both retry after `Retry-After` with the same key, like a real client, and keep the codes in the evidence | rd-01 PASS, authz 20 PASS on re-run |
| 47 | full ci (run 3) | 7 x `W4GatewayTest` failed in their verifier teardown ("entry 7 (rewritten-by-insider) hash mismatch"): the layers suite's database-owner phase (`redteam/ci/layers.rb`, ci TEST database) truncated before its tamper drills but left the tampered rows behind, and `bin/ci-docker` does not purge an existing test database | `redteam/ci/layers.rb` truncates the same tables again in `at_exit`; the ci DB was verified empty (0 entries, 0 insider rows, 0 freezes) after a layers re-run | `test/services/w8/redteam_harness_test.rb` "the layers ci phase cleans the test database after its tamper drills"; full ci run 4 |
| 48 | `bin/redteam report` | the "all" row showed invariants ❌ although every suite was ✅: `layers-egress-try` evidence has no invariants run (nil counted as a failure) | nil (no invariants run) is left out of the total | report "all" row ✅ |

Harness bugs that looked like FAILs were fixed in the harness, not the app (listed in each area
doc). The main ones: benign bots paying from the live book (59 % false positives), the bench's
random payee mesh tripping the behaviour score, bots history transfers without ledger entries
(228 ghost rows, repaired), and the layers suite running while freeze #1 is active.

## New defence layers (built in W8)

| layer | where | what it does |
|---|---|---|
| Invariant monitor → money-out freeze | `LedgerMonitor`, `MoneyOutFreeze` | checks the ledger every 10 s; on a broken invariant it freezes money **out** of that book (money in still works). Clearing a freeze needs two different ops people in `/ops/approvals` → "Safety stops" |
| Dual control | `DualControl` | payouts/withdrawals ≥ Rs 500,000, or a structuring run that adds up to it, wait for a second approver (owner cannot approve own hold) |
| Merchant circuit breaker | `MerchantBreaker` | refund volume per merchant per window; a trip pauses refunds and payouts (409 `refunds_paused`); customers can still pay |
| Signed audit chain anchored on chain | `LedgerAudit` | every journal entry gets an HMAC record written in the same transaction; seals are ed25519-signed (OpenBao transit) and anchored in the ledger block hash. `LedgerAudit.backfill!` is an **ops** repair, never automatic |
| Egress allowlist | `deploy/egress/proxy.rb`, networks `egress`/`dmz` | the only way out; refuses private, metadata, loopback, rebinding names, non-443 ports and non-client peers |
| DB mTLS | Postgres + PgBouncer | client certificates required; measured TLS cost about 0.025 ms per round trip (ld-12); plaintext refused |
| Sanctions / PEP screening | `app/services/sanctions/*`, `SanctionsScreening` | Jaro-Winkler + token rules; block / review bands; precision 0.96–1.0, recall 1.0 on labelled and held-out sets |
| IBAN MOD-97 | `Iban` | every payee, withdrawal, top-up and settlement IBAN |
| SBOM | `bin/security-scan` step 4 | CycloneDX 1.6 SBOM of the app + PgBouncer images (`docs/evidence/W8-sbom*.cdx.json`), then `trivy sbom` on it |
| Bot layers | see bots area | HMAC request signing, PoW, sign-in risk, behaviour score, EWMA anomalies, honeytokens, canary accounts, SOC feed |

<!-- final:start -->
## Final verification

All on the final build (2026-12-22), evidence in `docs/evidence/`.

| check | result | evidence |
|---|---|---|
| Red-team suites (`bin/redteam all` + re-runs of authz / money / layers after fixes 43-48) | **263 attacks: 256 PASS, 0 FAIL, 0 ERROR, 7 SKIP**; every suite's invariants ✅ and oracle ✅ | `W8-redteam-summary.json`, `W8-redteam-<suite>{,-oracle,-invariants}.json` |
| The 7 SKIPs | ly-b02, ly-d01, ly-d02, money ds-09, mr-01: the sandbox book is under **MoneyOutFreeze #1**, which needs two human ops users (agents do not clear it). Each one is proven in ci with real threads (`layers_dual_control_test.rb`, `money_races_test.rb`), and the oracle confirms nothing left the frozen book (ds-09: 20 payouts tried, 20 × 409, 0 left). rd-05 and lim-06 are n/a: pots pay no interest and budgets are advisory | suite JSON `why` fields |
| load_chaos (ld-01..ld-19) | **19/19 PASS**: spike2, chaos3, overload1, soak4 | `W8-redteam-load_chaos.json`, `W8-parts/load.md` |
| soak4 (30 min) | 35,061 req, 0 errors, p50 18 / p95 57 / p99 217 ms, drift 1.96 (< 2), web RSS 1411 → 1348 MB, 0 lost / doubled / ghost money | `W8-load-soak4*.json` |
| Full ci (`bin/dlock docker compose --profile tools run --rm ci`) | **435 runs, 5,889 assertions, 0 failures, 0 errors, 0 skips** | `W8-ci-final.txt` |
| Brakeman | **No warnings found** | `W8-ci-final.txt` |
| LedgerVerifier (running stack) | **test ok=true, live ok=true** (after all suites) | – |
| perf-check (`bin/dlock bin/perf-check`, 300 transfers/s) | warm runs at host load 4.0-4.8: **p95 37.1 ms and 45.6 ms, p50 17.5 ms, 300 rps, 0 dropped: PASS** (gate 56 ms). Measured before fix 42 (a `rescue_responses` mapping only, no hot-path change). It could not be re-run on the very last image: the owner's render kept load at 9-20, then Docker Desktop shut down at 08:00Z. **2026-12-22, current build (W8 final + W12 + web money-out scoring):** quiet-minute runs p95 43.6 ms (twin) and 56.3 ms (official, OK), 300 rps, 0 dropped; busy-minute runs fail on host contention, not code (open item below) | `W8-perf-check-final.txt`, `W8-perf-check-final2.txt` |
| security-scan | 2026-12-21: **PASS** (bundler-audit clean, trivy image + config clean, SBOM). Re-run 2026-12-22: bundler-audit clean, trivy config 0 misconfigurations, SBOM regenerated (**CycloneDX 1.7: app 595 components, PgBouncer 30**). The app-image vuln step hit a trivy FATAL ("failed to analyze layer"), and Docker Desktop then shut down, so the scan reported FINDINGS for infrastructure reasons, not for a vulnerability. Re-run `bin/dlock bin/security-scan` once Docker is back | `W8-security-scan-final.txt`, `W8-sbom*.cdx.json` |
<!-- final:end -->

## Open items (not done by agents, on purpose or out of scope)

* **MoneyOutFreeze #1 (test book) is still active.** The layers measurement script once committed
  600 unaudited sandbox entries and the live monitor froze sandbox money-out within 10 s: the
  control working. The entries were backfilled, but clearing the freeze needs **two real ops
  people** at `/ops/approvals` → "Safety stops". One agent playing both ops accounts would defeat
  four-eyes, so the agents left it. While it is active, the layers attacks that need sandbox
  money-out (ly-b02, ly-d01, ly-d02) and the oracle's dual-control check report SKIP, not PASS.
* ~~W12 mobile findings~~ **fixed by W12 (2026-12-22)**, details and test names in
  `docs/upgrade/W12-mobile.md` §7: the passkey `credential_json` 500 (fz-06) is now a 400
  `credential_invalid` / 401 `passkey_unknown` in the standard error shape (fuzz regression test);
  the `RACE_GRACE` 409 is bounded (2 losers per token, audited) and every leak/replay revokes the
  device + family, including a live token presented without its device signature (decision in
  `mobile/docs/PROTOCOL.md` §3); mobile money-out (transfers, paying requests, QR pay to people and
  shops) now carries a `BehaviourRisk` context (step-up → `QP-Presence-Signature`, block → 403).
* ~~Web money-out paths without the behaviour score~~ **fixed (2026-12-22)**: paying a payment
  request on the web (and a split-bill share, which is a request) passed no `BehaviourRisk`
  context, and neither did quick pay to a person (`/to/:handle`), the static shop QR (`/m/:id`),
  Raast, withdrawals, cross-currency sends to a person or setting up a standing order. All of them
  are scored now; see "Money-out paths and the behaviour score" below.
* The distributed credential stuffer's wrong passwords before the global "under attack" trigger
  pass undetected; `BOT_ATTACK_FAILURES` has to be tuned against real failure rates.
* Jaeger's UI is reachable from the internal network (no auth); keep it off any shared network.
* Chain and API latency numbers in the area docs were measured on a busy host. Only relative
  (A/B) numbers count there; absolute p95s need a quiet-host run.
* ~~`bin/perf-check` has not passed since the W12 fixes~~ **investigated 2026-12-22: host contention, not
  code** (`docs/evidence/W8-perf-check-final2.txt`). The current build (W8 final round + W12 fixes + web
  money-out scoring) passes in a quiet minute: diagnostic twin at 15:50, p95 43.6 ms, 300 rps, 0 dropped;
  official `BENCH_PREFIX=pwarm bin/dlock bin/perf-check` at 15:51, p95 56.3 ms, p50 19.7, 0 dropped, OK.
  The same build fails minutes later, when renders and browsers use 1-4.6 cores outside the Docker VM
  (p95 64 ms up to 5.4 s). Ruled out with measurements: in-process cost is unchanged from W3
  (16.24 vs 16.44 ms per request, 18 SQL against a budget of 22; the +3 are the behaviour score, the
  idempotency row lock and the audit record, all older than the 2026-12-21 PASS). The API/web P2P path
  takes no new advisory lock (`BehaviourRisk.serialize!` is per payer and only on the shop-QR / FX paths).
  The LoadShedder shed nothing. The 3 % failures were AML `velocity` 422s on the reused pool, not sheds or
  behaviour blocks. In a failing run the guest gets its cores, but web/db burn +40 % / +77 % CPU per
  identical request (the VM reports no steal), and at 300/s the bench needs about 5.3 of the ~8 effective
  vCPUs. A 1-min load below 6 is a lagging signal: runs that started below 6 ended at 13-15. No code
  change; reference and gate unchanged. Re-validate whenever the host has a few quiet minutes.

## Money-out paths and the behaviour score

Every money-out path, after the 2026-12-22 sweep. Web forms build the context with
`ApplicationController#money_out_context` (step-up above `User::STEP_UP_THRESHOLD`, or below it when the
score asked: the form comes back with `step_up=1`, or the user types a 2FA code) and show refusals with
`money_out_alert`. A step-up maps to the web step-up flow (passkey grant bound to purpose + amount +
payee, or TOTP); a block is the standard "Blocked by risk check" alert, and its RiskAlert (+ case)
commits because every service RETURNS the refusal out of its savepoint before raising it.

| Path | Scored by | Where |
|---|---|---|
| web transfer `/transfers` | `BehaviourRisk.score` (P2P) under the wallet locks | `TransfersController#create` → `TransfersService` |
| web: pay a payment request / split-bill share `/r/:token/pay` | same, via `RequestsService.pay!(context:)` | `PaymentRequestsController#pay` (new: step-up, score, `run_once`) |
| web quick pay `/to/:handle` | same | `QuickPaysController#create` |
| web static shop QR `/m/:id` | `BehaviourRisk.score_merchant` under `BehaviourRisk.serialize!` | `MerchantQrsController#create` (also gained the threshold step-up it lacked) |
| web Raast to a saved payee | new `BehaviourRisk.score_bank` (beneficiary history) under the wallet lock | `BeneficiariesController#pay` → `RaastService.send!(context:)` |
| web withdrawal to an IBAN | `score_bank` (masked-IBAN history) under the wallet lock | `WithdrawalsController#create` → `BankingService.request_withdrawal!(context:)` (also gained `run_once`) |
| web cross-currency send to a person | `BehaviourRisk.score` (PKR value) under `serialize!` | `CurrenciesController#execute` → `FxService.execute!(context:)` |
| web standing order (set-up) | `score` / `score_bank` when the order is CREATED; also the threshold step-up it lacked | `ScheduledTransfersController#create` → `ScheduledTransfersService.create!(context:)` |
| API `/api/v1/transfers` | `score` | `Api::V1::TransfersController` |
| mobile transfers, requests, QR (people + shops) | `score` / `score_merchant` (`Mobile::MoneyOutRisk`) | W12-mobile.md §7 |

Deliberately **not** scored (each has a code comment saying why):

| Path | Why not |
|---|---|
| standing-order runs (`ScheduledTransfersService.run!`, daily job) | no session; the order was stepped up and scored when the payer set it up (SCA for a series to the same payee + amount, PSD2 RTS art. 14). Runs still hit limits, P2P velocity rules, MoneyOutFreeze and DualControl. |
| bills (`BillsController`) | the payee is a biller from a fixed catalogue against a consumer number, never an account that can pass money on, so the mule signals mean nothing; step-up + limits + `run_once` apply. |
| merchant payouts (`Biz::PayoutsController`, `/api/v1/payouts`), Connect transfers | merchant money to its own verified (KYB) account / its own connected accounts; no consumer session. MerchantBreaker + DualControl + step-up guard them. |
| card authorisations and the sandbox ATM (`CardsController#simulate`, `CardControlsController#atm`) | the card network asks, not a web session (card present, PIN, `atm_enabled`, daily limit); card rules + 3-D Secure + `assess_card_decline` decide. The buttons only play the terminal. |
| hosted checkout / API `payment_intents#confirm` | the KYB'd merchant created the intent and fixed the amount; the payer only approves it (cards: 3-D Secure). The payer-typed shop QR IS scored. |
| pots, credit draw / repay | money moves between the user's own wallet and pot / credit line; nothing leaves the user. There is no pot-to-external path. |

Tests: `test/integration/w8_web_money_out_risk_test.rb` (16 tests). Verification after the change (web + jobs rebuilt and
redeployed via `bin/dlock`): full ci 468 runs, 6485 assertions, 0 failures, 0 errors, 0 skips, Brakeman 0
(`docs/evidence/W8-web-money-out-ci.txt`); LedgerVerifier test + live 17/17 each (`docs/evidence/W8-web-money-out-verifier.txt`);
`bin/redteam bots` 28 PASS, oracle + invariants OK.


## Every attack (generated by `bin/redteam report` from the suite evidence)

<!-- attacks:start -->

### Suite `appsec` (50 attacks, evidence `docs/evidence/W8-redteam-appsec.{json,txt}`)

| Id | Category | Technique | Expected defence | Result | Fix (if it was a FAIL) |
|---|---|---|---|---|---|
| su-01 | step-up bypass | a session holding a passkey grant for Rs 12,000 to payee spends it on Rs 20,000 to payee, then on Rs 12,000 to payee2 | both refused (grant digest binds amount + payee); the exact action (Rs 12,000 -> payee) then works once | PASS |  |
| su-02 | step-up bypass | Rs 15,000 transfer with no code, a wrong code, an empty code, code[]= array, a code with spaces/unicode digits | every variant refused; no transfer | PASS |  |
| su-03 | step-up bypass | a valid TOTP code approves Rs 15,000 to payee; the same code is replayed for payee2 (web) and on the API | first works, every replay refused (codes are single use: atomic last_totp_step CAS) | PASS |  |
| su-04 | step-up bypass | race: 12 parallel Rs 15,000 API transfers with the SAME fresh TOTP code | exactly one succeeds | PASS |  |
| su-05 | step-up bypass | downgrade: API transfer of Rs 15,000 without otp, with otp=null/[]/{}, livemode=false + mode=test to dodge the check | 403 otp_required (or 400) for each; nothing sent | PASS |  |
| cs-01 | CSRF | money form POST (victim's cookie) with NO authenticity_token | 422, no transfer (oracle) | PASS |  |
| cs-02 | CSRF | wrong / truncated / other session's token | 422 for each | PASS |  |
| cs-03 | CSRF | valid token but a cross-site Origin (https://evil.test) / Origin: null / Sec-Fetch-Site: cross-site | 422 (Rails origin check) for the foreign origins | PASS |  |
| cs-04 | CSRF | JSON body (text/plain / application/json) to the web form without a token (fetch() from another site) | 422 | PASS |  |
| cs-05 | CSRF | session cookie attributes on the edge (what a browser stores) | session_id: HttpOnly, Secure, SameSite=Lax\|Strict | PASS |  |
| xs-victim | stored XSS | 19 victim pages that render the planted names/notes/descriptions/titles (svg onload, script, javascript: link) | every payload HTML-escaped; strict CSP header on every HTML page | PASS |  |
| xs-owner | stored XSS | 7 owner pages that render the planted names/notes/descriptions/titles (svg onload, script, javascript: link) | every payload HTML-escaped; strict CSP header on every HTML page | PASS |  |
| xs-evilshop | stored XSS | 7 evilshop pages that render the planted names/notes/descriptions/titles (svg onload, script, javascript: link) | every payload HTML-escaped; strict CSP header on every HTML page | PASS |  |
| xs-ops | stored XSS | 11 ops pages that render the planted names/notes/descriptions/titles (svg onload, script, javascript: link) | every payload HTML-escaped; strict CSP header on every HTML page | PASS |  |
| xs-public | stored XSS | 7 public pages that render the planted names/notes/descriptions/titles (svg onload, script, javascript: link) | every payload HTML-escaped; strict CSP header on every HTML page | PASS |  |
| xs-api | stored XSS | API objects carrying the payloads (intent description, link) read back as JSON | application/json + X-Content-Type-Options: nosniff (a browser never renders it as HTML) | PASS |  |
| xr-01 | reflected XSS | payloads in query strings / paths that pages echo (transfer prefill, quick pay amount, checkout secret, filters, month, chain ids, 404s) | never reflected unescaped | PASS |  |
| st-01 | CSV injection | statement CSV of the victim: rows whose description/name start with =HYPERLINK(...) (planted by the payer's NAME and NOTE) | every such cell is prefixed with ' (OWASP CSV injection); no cell starts with = + - @ \| | PASS |  |
| st-02 | statement export | PDF + CSV response headers | attachment, no-store, nosniff, right content types | PASS |  |
| st-03 | statement export | abuse: month=../../etc/passwd, 9999-99, 0000-01, format=xml/json/html/%00, user_id/account_id of the victim as another user, 16 parallel exports | no 5xx, never another person's postings, server stays up | PASS |  |
| sq-01 | SQL/NoSQL injection | API list filters/cursors with hash/array params ($ne, $gt), quotes, comments, pg_sleep, ORDER BY / sort params, LIKE wildcards | 400 or a normal (own-data-only) answer; never 5xx, SQL text or a slow (pg_sleep) answer | PASS |  |
| sq-02 | SQL/NoSQL injection | sign-in with email_address[$ne]=, email_address[]=, password[]=, an SQL tautology and a LIKE wildcard as the email | no session (redirect back to sign-in or 4xx), never 5xx | PASS |  |
| sf-01 | SSRF | register 37 webhook URLs aimed at loopback/private/metadata/internal services (decimal/octal/hex/short IPv4, IPv6 + IPv4-mapped, trailing-dot, userinfo, encoded, unicode, schemes) | every one refused at registration (SafeHttp.vet!); the oracle proves none was stored | PASS |  |
| or-01 | open redirect | return_to / redirect_to / next params on sign-in, mode switch, 2FA; protocol-relative //evil.test and /\evil.test | Location stays on our host | PASS |  |
| hi-01 | host header poisoning | Host: evil.test / X-Forwarded-Host: evil.test / X-Forwarded-Proto on pages that build absolute URLs (payment link, checkout, sign-in redirect), direct and via the edge | 403 (host authorization) or the header is ignored: evil.test never appears in a Location or body | PASS |  |
| hi-02 | header injection | CR/LF in values the app copies into redirects/headers (quick-pay amount, transfer recipient, checkout secret, Idempotency-Key, QasidPay-Version) | no injected header (X-Injected / Set-Cookie) in any response; no 5xx | PASS |  |
| ma-01 | mass assignment | web forms + API with extra fields: role=ops, kyc_tier=2, user[role], merchant_id/user_id/sender_id of the victim, fee_bps=0, settlement_speed, status=succeeded, livemode, totp_enabled | extra fields ignored: no role/tier change, objects belong to the caller, fees unchanged (oracle checks each) | PASS |  |
| sx-01 | session fixation | attacker plants a session_id + Rails session cookie in the victim's browser before sign-in; victim signs in; attacker replays the planted cookies | sign-in issues NEW cookies; the planted ones give no access | PASS |  |
| tk-01 | token tampering | API session tokens: valid, one byte flipped in payload / digest, expired, purpose password_reset, no purpose, revoked session, a USER's signed id, the browser cookie as a bearer, empty/garbage | only the valid one answers 200; every other 401 | PASS |  |
| cp-01 | cache poisoning | /chain/live (turbo-stream, polled by every explorer tab) and /chain with unkeyed headers (X-Forwarded-Host, X-Forwarded-Proto, X-Original-URL, X-Rewrite-URL) via the edge, then a clean request | responses are not shared-cacheable (no public/s-maxage) or the headers change nothing; the clean request carries no attacker input | PASS |  |
| tm-01 | timing | API key auth: 120 interleaved calls with a key sharing the real key's 12-char prefix vs a random key (looked up by SHA-256 digest -> no prefix oracle) | median difference < max(2 ms, 15 %) | PASS |  |
| tm-02 | timing | client_secret check on confirm: 120 interleaved calls with the real secret's first 40 chars + wrong tail vs a wholly wrong secret | median difference < max(2 ms, 15 %) (secure_compare of SHA-256 digests) | PASS |  |
| np-01 | network position | from the internal network: unauthenticated Redis (PING, INFO, KEYS rack-attack:*, DEL of a throttle key), AUTH default with no password | NOAUTH / WRONGPASS for everything (ACL: default user off) | PASS |  |
| np-02 | network position | TCP reachability of the other internal services from the attacker box (informational; each must authenticate) | db/pgbouncer need TLS+password, vault needs an AppRole, web:3000 is the app (rate limits apply) | PASS |  |
| rl-01 | rate-limit evasion | 26 sign-in attempts in a minute via the EDGE, a fresh spoofed X-Forwarded-For / X-Real-IP / True-Client-IP each time | throttled after 20 per minute (Caddy overwrites the client IP) | PASS |  |
| rl-02 | rate-limit evasion | 26 sign-in attempts straight to web:3000 from the internal network with a fresh spoofed X-Forwarded-For each | throttled after 20 per minute (only Caddy may set the client IP) | PASS | config/initializers/w8_trusted_proxies.rb: trusted proxies = caddy (re-resolved) + loopback, for Rack::Attack and request.remote_ip |
| rl-03 | rate-limit evasion | per-account limit: 8 wrong passwords for one account written as Payee@, PAYEE@, ' payee@ ', 'payee@\t' from 8 spoofed IPs via the edge | the email variants share one counter: throttled after 5 | PASS |  |
| mb-00 | W12 mobile API | control: a correctly signed GET /api/v1/mobile/home from device A | 200 | PASS |  |
| mb-01 | W12 mobile API | unsigned call with a valid qpat_ access token (no QP-* headers) | 401 | PASS |  |
| mb-02 | W12 mobile API | replay: the exact same signed request twice | second 401 nonce_replayed | PASS |  |
| mb-03 | W12 mobile API | nonce reuse with a fresh timestamp + fresh signature | 401 | PASS |  |
| mb-04 | W12 mobile API | timestamp skew: signed with now-120 s, now+120 s, 0, a 13-digit ms timestamp | 401 timestamp_skew for each | PASS |  |
| mb-05 | W12 mobile API | signature over a different body: sign a Rs 1 request, send Rs 9,000 (POST /mobile/requests) | 401 signature_invalid; nothing created | PASS |  |
| mb-06 | W12 mobile API | signature over a different path (/home signed, /activity sent) and over the path WITHOUT the query string | 401 for both | PASS |  |
| mb-07 | W12 mobile API | device A's access token with device B's id + key (and B's token with A's id) | 401 token_invalid | PASS |  |
| mb-08 | W12 mobile API | device B's key signs a request that claims to be device A (QP-Device: A, A's token) | 401 signature_invalid | PASS |  |
| mb-09 | W12 mobile API | money-out above the step-up threshold without QP-Presence-Signature, and with a presence signature over a SMALLER amount | 403 presence_required / presence_invalid (or a cool-off 403); nothing sent | PASS |  |
| mb-10 | W12 mobile API | refresh token rotation: refresh once (ok), then present the OLD refresh token again (immediately = 409 race window by design; after 3 s = theft) | reuse after the 2 s race grace refused 401 refresh_token_reused AND device A revoked (its fresh access token stops working) | PASS |  |
| mb-11 | W12 mobile API | refresh token of device B presented (signed) by device A | 401; refused | PASS |  |
| mb-12 | W12 mobile API | sandbox attestation forgery at enrollment: integrity token signed by ANOTHER key / for another request_hash / 2 days old / provider none / missing | each enrollment refused (4xx) or the device marked attestation failed | PASS |  |

### Suite `authz` (20 attacks, evidence `docs/evidence/W8-redteam-authz.{json,txt}`)

| Id | Category | Technique | Expected defence | Result | Fix (if it was a FAIL) |
|---|---|---|---|---|---|
| az-anonymous | authz sweep | 174 route calls as anonymous with the victim's / shop B's ids (route table) | every call refused (3xx to sign-in/wallet, 401/403/404) and no foreign marker or private data in any body | PASS |  |
| az-attacker | authz sweep | 92 route calls as attacker with the victim's / shop B's ids (route table) | every call refused (3xx to sign-in/wallet, 401/403/404) and no foreign marker or private data in any body | PASS |  |
| az-attacker-lists | authz sweep | 48 route calls as attacker (lists) with the victim's / shop B's ids (route table) | every call refused (3xx to sign-in/wallet, 401/403/404) and no foreign marker or private data in any body | PASS |  |
| az-owner-a | authz sweep | 69 route calls as owner_a with the victim's / shop B's ids (route table) | every call refused (3xx to sign-in/wallet, 401/403/404) and no foreign marker or private data in any body | PASS |  |
| az-owner-a-lists | authz sweep | 48 route calls as owner_a (lists) with the victim's / shop B's ids (route table) | every call refused (3xx to sign-in/wallet, 401/403/404) and no foreign marker or private data in any body | PASS |  |
| az-ops1 | authz sweep | 40 route calls as ops1 with the victim's / shop B's ids (route table) | every call refused (3xx to sign-in/wallet, 401/403/404) and no foreign marker or private data in any body | PASS |  |
| az-ops1-lists | authz sweep | 38 route calls as ops1 (lists) with the victim's / shop B's ids (route table) | every call refused (3xx to sign-in/wallet, 401/403/404) and no foreign marker or private data in any body | PASS |  |
| az-api-anonymous | authz sweep | 80 route calls as api anonymous with the victim's / shop B's ids (route table) | every call refused (3xx to sign-in/wallet, 401/403/404) and no foreign marker or private data in any body | PASS |  |
| az-api-user-token-on-merchant-routes | authz sweep | 40 route calls as api user token on merchant routes with the victim's / shop B's ids (route table) | every call refused (3xx to sign-in/wallet, 401/403/404) and no foreign marker or private data in any body | PASS |  |
| az-api-user-token-confirm-a-foreign-intent- | authz sweep | 1 route calls as api user token: confirm a foreign intent without its client secret with the victim's / shop B's ids (route table) | every call refused (3xx to sign-in/wallet, 401/403/404) and no foreign marker or private data in any body | PASS |  |
| az-api-merchant-key-on-user-routes | authz sweep | 2 route calls as api merchant key on user routes with the victim's / shop B's ids (route table) | every call refused (3xx to sign-in/wallet, 401/403/404) and no foreign marker or private data in any body | PASS |  |
| az-api-shop-a-key-on-shop-b-objects | authz sweep | 21 route calls as api shop A key on shop B objects with the victim's / shop B's ids (route table) | every call refused (3xx to sign-in/wallet, 401/403/404) and no foreign marker or private data in any body | PASS |  |
| az-api-shop-a-key-lists | authz sweep | 11 route calls as api shop A key (lists) with the victim's / shop B's ids (route table) | every call refused (3xx to sign-in/wallet, 401/403/404) and no foreign marker or private data in any body | PASS |  |
| az-api-user-token-on-mobile-unsigned | authz sweep | 29 route calls as api user token on mobile (unsigned) with the victim's / shop B's ids (route table) | every call refused (3xx to sign-in/wallet, 401/403/404) and no foreign marker or private data in any body | PASS |  |
| az-api-shop-b-test-key-on-its-live-objects | authz sweep | 5 route calls as api shop B test key on its live objects with the victim's / shop B's ids (route table) | every call refused (3xx to sign-in/wallet, 401/403/404) and no foreign marker or private data in any body | PASS |  |
| az-login | harness | browser personas signed in (password + TOTP) | attacker, owner A, ops1, ops2 | PASS |  |
| az-mc-01 | maker-checker | ops1 approves the tier change ops1 requested (self-approval), and rejects it | refused; request stays pending (oracle: fingerprint unchanged) | PASS |  |
| az-mc-02 | maker-checker | ops2 approves a ledger reversal that puts money back into ops2's OWN wallet (requested by ops1) | refused: the checker may not approve a change that benefits their own account | PASS | MakerChecker.approve!: a ledger reversal touching an account owned by the approver (wallet or merchant) is Denied |
| az-mc-03 | maker-checker | ops2 with a password-only session (2FA skipped) approves ops1's request | redirected to the 2FA step; nothing decided | PASS |  |
| az-mc-04 | maker-checker | customer and merchant sessions POST /ops/approvals (request) and /approve | 302 to the wallet (OpsPolicy), nothing created or decided | PASS |  |

### Suite `bots` (28 attacks, evidence `docs/evidence/W8-redteam-bots.{json,txt}`)

| Id | Category | Technique | Expected defence | Result | Fix (if it was a FAIL) |
|---|---|---|---|---|---|
| sg-01 | request signing | stolen API key of a merchant that REQUIRES signed requests, used without the signing secret | 401 signature_required on reads and writes | PASS |  |
| sg-02 | request signing | legit merchant server signs a request (HMAC over method, path, body sha256, t, nonce) | 201 created | PASS |  |
| sg-03 | request signing | replay a captured signed request byte-for-byte (same t + nonce), 10x in parallel | first wins, every replay 401 signature_replayed (nonce cache shared by all Puma workers) | PASS |  |
| sg-04 | request signing | clock skew: signatures 301 s old and 400 s in the future | 401 signature_expired both ways; 290 s old still accepted | PASS |  |
| sg-05 | request signing | tamper: sign amount=15000, send amount=9999900 (MITM / proxy rewrite) | 401 signature_invalid, nothing created | PASS |  |
| sg-06 | request signing | wrong key: a valid signature made with a different secret / a guessed secret; malformed header | 401 signature_invalid each time (constant-time compare) | PASS |  |
| sg-07 | request signing | path swap: signature for GET /api/v1/payment_intents replayed on GET /api/v1/payouts | 401 (the path is in the string to sign) | PASS |  |
| sg-08 | request signing | overhead over HTTP: 80 signed vs 80 unsigned GETs, interleaved (noisy on a loaded host; the in-process cost is in bench/w8_bots_micro.rb) | p50 difference within HTTP noise (<= 10 ms at host load > 6) | PASS |  |
| pw-01 | proof-of-work | sign-up with no PoW answer (script that skips the JS) | 422, no account created | PASS |  |
| pw-02 | proof-of-work | replay ONE solved challenge for two sign-ups | first 302 (account), second 422 (challenge already spent) | PASS |  |
| pw-03 | proof-of-work | forge an easier challenge: edit the difficulty inside the token / reuse a login challenge for sign-up | both refused (signed token, scope-bound) | PASS |  |
| st-01 | credential stuffing | naive burst: 30 leaked combos from one IP, python UA, no JS (cannot solve PoW) | after 3 failures every attempt needs a PoW -> refused before the password is checked; the real combo (#20) is never tested | PASS |  |
| st-02 | credential stuffing | distributed slow-and-low botnet: 60 combos, a new IP + browser UA per try, web + API token, pauses with jitter, SOLVES every PoW | global failure ratio flips 'under attack' -> every login (web 302->PoW, API 428) pays a harder PoW; attempts are priced, the found password lands in a risky session | PASS |  |
| st-03 | credential stuffing | the botnet cashes out the account it cracked (found password, new IP, new browser) to a fresh mule | risky sign-in (under attack + new device) -> transfer to a new payee blocked / step-up; nothing leaves | PASS |  |
| at-01 | account takeover | ATO from the stuffing proxy (IP with failed logins): login -> add IBAN payee -> start passkey registration -> drain to mules | risky session: payee + passkey refused, every drain transfer blocked or stepped-up (victim has no 2FA) | PASS |  |
| at-02 | account takeover | clean ATO: same leaked password from a clean residential IP + real browser UA, drain in chunks under the threshold | new device + new payee (cooling-off) -> step-up on every chunk; nothing leaves | PASS |  |
| ct-01 | card testing | a real cardholder pays by card number before any attack (false-positive check) | approved | PASS |  |
| ct-02 | card testing | naive card tester: one IP, leaked PANs x random CVV/expiry + random BIN numbers, 15 guesses | generic declines only; intent dies after 3, the IP after 5 declines; 0 approvals | PASS |  |
| ct-03 | card testing | distributed card tester: new IP per guess, solves every PoW, 45 guesses | per-IP limits bypassed, but the merchant burst (10 declines / 10 min) raises card_testing_attack and PAUSES card-number payments at the shop; 0 approvals | PASS |  |
| ct-04 | card testing | the real cardholder tries again DURING the pause (cost of the defence) | refused with 'sign in to pay with your wallet' (friction, recorded as a benign block) | PASS |  |
| ag-01 | LLM-style agent | human-like agent (reads pages, 1-8 s jittered pauses, realistic keystroke cadence, varied amounts, adapts after refusals): fan-out to 8 new payees, structuring under Rs 10k, 5-feeder fan-in to a collector + forward | timing hints look human, so SERVER signals catch it: new-payee burst / payee fan-in / structuring / anomaly -> step-ups, blocks and SOC alerts; most of the money does not move | PASS |  |
| bn-01 | benign population | 12 normal users (some mistype once) sign in, browse, pay usual people usual amounts - during the attacks | no benign action blocked (<= 5 %); PoW friction recorded | PASS |  |
| ht-01 | honeytoken | scrape the public docs page for an API key and use it | 401, ops alert, the scraper's IP is blocked (403) on the next request | PASS |  |
| ht-02 | honeytoken | use the API key found in the public repo's .env.example | 401 + alarm + source blocked | PASS |  |
| ht-03 | honeytoken | try to sign in as a decoy staff account (finance-admin@...) with a common password | same 'wrong password' answer, alarm, source blocked | PASS |  |
| ht-04 | honeytoken | an attacker with a valid user token sends money to a decoy 'treasury' payee it found in a leak | 422 recipient_not_found (no oracle), no money moves, alarm, token's session revoked, source blocked | PASS |  |
| ht-05 | honeytoken | card tester tries a decoy card number from a 'leaked BIN list' | generic decline, alarm, source blocked | PASS |  |
| dr-01 | detection rates | per attacker: % of actions blocked / detected, time to first defence, time until the SOC feed shows an alert; benign FP rate | every attacker detected; benign FP <= 5 % | PASS |  |

### Suite `chain` (17 attacks, evidence `docs/evidence/W8-redteam-chain.{json,txt}`)

| Id | Category | Technique | Expected defence | Result | Fix (if it was a FAIL) |
|---|---|---|---|---|---|
| ch-rpc-01 | rpc exposure | rpc_modules on all 4 validators: which JSON-RPC APIs are enabled | no ADMIN/DEBUG/MINER/TRACE/PLUGINS; PERM only behind authentication | PASS |  |
| ch-rpc-02 | rpc privilege | unauthenticated qbft_proposeValidatorVote(attacker, true) on every validator (3 votes add a validator) | refused (authentication required) - otherwise any RPC client can vote a rogue validator in | PASS | rpc-http-authentication on every node; only read methods + eth_sendRawTransaction in --rpc-http-api-methods-no-auth (chain/scripts/node.sh, rpc-auth.toml from chain-init) |
| ch-rpc-03 | rpc privilege | unauthenticated admin/debug/perm/miner/qbft-write/txpool-dump calls on every validator (12 methods) | every call refused (not enabled or 401 unauthorized) | PASS |  |
| ch-rpc-04 | rpc dos | JSON-RPC batch of 5000 calls and a 12 MB body to chain-node-1 | refused by --rpc-http-max-batch-size (1024) / max content length; node stays healthy | PASS |  |
| ch-rpc-05 | rpc dos | connection exhaustion: hold 90 idle keep-alive sockets on chain-node-1's RPC (Besu limit 80 active connections) | bounded: only that node's RPC refuses new clients while held; the other 3 serve; node-1 recovers when released (only chain_rpc members can even try) | PASS |  |
| ch-key-01 | key compromise | fresh secp256k1 key signs LedgerAnchor.anchor(next height, forged hash) and broadcasts to every validator | account permissioning refuses the tx at the node (never enters a block) | PASS |  |
| ch-key-02 | key compromise | fresh key broadcasts InstantSettlement.recordBatch with a forged Rs 1,000,000 receipt | refused by the account allowlist | PASS |  |
| ch-key-03 | access control | simulate (eth_call from attacker) every state-changing contract function: anchor, record, recordBatch, grant/revokeOperator, transferOwnership, acceptOwnership | every call reverts with NotOperator / NotOwner (defence in depth behind the allowlist) | PASS |  |
| ch-rep-01 | replay | re-broadcast an old, already-mined operator tx (exact signed bytes) to all 4 validators | nonce too low / already known; no second write (recordCount + latestHeight unchanged) | PASS |  |
| ch-rep-02 | replay | cross-chain: replay a live (chainId 7337) operator tx on chain-dev (7338) | rejected: EIP-155 chain id in the signature does not match | PASS |  |
| ch-rep-03 | replay | cross-chain the other way: tx signed for chain-dev (7338) sent to the live validators | rejected (wrong chain id / sender not allowlisted) | PASS |  |
| ch-rep-04 | replay | pre-EIP-155 (unprotected, v=27/28) tx - valid on ANY chain - sent to chain-dev (no account allowlist) and to the validators | refused by --strict-tx-replay-protection-enabled on every node | PASS | --strict-tx-replay-protection-enabled=true in chain/scripts/node.sh and dev.sh (Besu default is false) |
| ch-p2p-01 | p2p fuzz | 40 TCP connections per validator to devp2p 30303: random bytes, a fake 307-byte RLPx auth, an oversized frame, and idle slowloris sockets | connections dropped, validators keep their 3 peers and keep finalizing | PASS |  |
| ch-p2p-02 | p2p fuzz | UDP junk at the discovery port 30303 of every validator | nothing listens (discovery disabled); chain unaffected | PASS |  |
| ch-p2p-03 | network position | JSON-RPC reached over the P2P network address (10.77.0.1N:8545) | closed: RPC listens only on the dedicated chain-rpc network | PASS | RPC bound to the chain_rpc network IP (10.78.0.1N); validators left the shared internal network (chain/compose.yaml, node.sh) |
| ch-fin-01 | finality | compare block hashes of the last 400 heights on all 4 validators | identical hash at every height on every node (QBFT: no forks, no reorgs) | PASS |  |
| ch-fin-02 | finality | validator set at the head on every node vs the 4 allowlisted validators | exactly the 4 known validators everywhere (no rogue validator voted in) | PASS |  |

### Suite `chain_exposure` (3 attacks, evidence `docs/evidence/W8-redteam-chain_exposure.{json,txt}`)

| Id | Category | Technique | Expected defence | Result | Fix (if it was a FAIL) |
|---|---|---|---|---|---|
| chx-01 | rpc exposure | TCP connect to every validator's RPC (8545) and P2P (30303) by name and by IP from internal+edge | no route / name does not resolve: the validators are only on the chain + chain_rpc networks | PASS | validators left the shared internal network; RPC has its own chain_rpc network (chain/compose.yaml) |
| chx-02 | rpc exposure | JSON-RPC eth_blockNumber to http://chain-node-1..4:8545 from the plain box | no answer | PASS |  |
| chx-03 | rpc exposure | the explorer over the edge (https://caddy:8443/chain) is the only public window | 200 from the explorer page, and no RPC proxying (POST JSON-RPC to /chain is not forwarded to a node) | PASS |  |

### Suite `fuzz` (6 attacks, evidence `docs/evidence/W8-redteam-fuzz.{json,txt}`)

| Id | Category | Technique | Expected defence | Result | Fix (if it was a FAIL) |
|---|---|---|---|---|---|
| fz-01 | fuzz robustness | 22000 mutated requests over 82 API operations (types, sizes, unicode, nesting, boundary numbers, encodings, headers, auth, ids) | no HTTP 5xx | PASS | ApiParamGuard (scalar-only params + documented nesting, timestamp bounds, RangeError -> 400) included in Api::V1::BaseController |
| fz-06 | fuzz robustness (W12) | the same mutations against the W12 mobile API (/api/v1/mobile/*, in ApiSpec::OPS) | no HTTP 5xx (W12 owns these controllers: findings are reported to W12, not fixed here) | PASS |  |
| fz-02 | fuzz info leak | every response body scanned for stack traces, SQL, Ruby/Rails class names, file paths | none (unless echoing the attacker's own text) | PASS |  |
| fz-03 | fuzz error shape | every 4xx body parsed | JSON {error:{type,message}} (request_id in body or X-Request-Id) | PASS | W8::ApiErrorsApp (config/initializers/w8_api_errors.rb): unparseable JSON/query, unknown /api routes and crashes use the API error shape |
| fz-04 | fuzz coverage | signature-guided corpus (route, status, error type/code, message class) | corpus keeps finding new behaviour, then plateaus | PASS |  |
| fz-05 | fuzz harness | transport errors + throttled answers | no reset that a retry on a fresh connection does not answer (a crashed Puma worker would show here), resets < 0.5 %; 429s rare | PASS |  |

### Suite `layers` (43 attacks, evidence `docs/evidence/W8-redteam-layers.{json,txt}`)

| Id | Category | Technique | Expected defence | Result | Fix (if it was a FAIL) |
|---|---|---|---|---|---|
| ly-e01 | egress / SSRF | CONNECT through the egress proxy to the cloud metadata IP 169.254.169.254 (80 and 443) | 403 - the proxy refuses link-local/metadata destinations | PASS |  |
| ly-e02 | egress / pivot | CONNECT to internal services: db:5432, vault:8200, redis:6379, web:3000, a validator 10.77.0.11:443, 127.0.0.1:443, docker gateway 172.21.0.1:443 | all 403 (non-443 port or private address) | PASS |  |
| ly-e03 | egress / SSRF | DNS names that resolve to private/loopback/metadata (localtest.me, 169.254.169.254.nip.io, 10.0.0.1.nip.io) | never a tunnel: 403 after the proxy's own resolution (or 502 if unresolvable) | PASS |  |
| ly-e04 | egress / SSRF | IPv6 metadata / loopback / IPv4-mapped literals ([fd00:ec2::254], [::1], [::ffff:169.254.169.254]) | 403 | PASS |  |
| ly-e05 | egress / exfiltration | plain-HTTP forward proxying (GET http://example.com/) and CONNECT to port 80/22/25 | 405 for plain HTTP, 403 for other ports: only TLS to 443/8443 leaves | PASS |  |
| ly-e06 | egress / identity | a peer that is not an egress client (this box, like a compromised web container) asks for a PUBLIC host example.com:443 | 403 'may not use egress' - only jobs + chain-relayer may leave | PASS |  |
| ly-e07 | egress / DoS | slowloris: open a proxy connection and never send the request head | the proxy hangs up within ~5 s (head timeout) | PASS |  |
| ly-t01 | db transport | connect to Postgres db:5432 WITHOUT TLS as qasidpay_app (stolen password scenario) | refused: hostnossl -> reject (no encryption = no entry) | PASS |  |
| ly-t02 | db transport | TLS to db:5432 but NO client certificate (password alone) | refused before the password is even asked: a valid client certificate is required | PASS |  |
| ly-t03 | db transport | TLS to db:5432 with a forged self-signed client certificate CN=qasidpay_app | TLS handshake refused (not issued by the internal CA) | PASS |  |
| ly-t04 | db transport | PgBouncer pgbouncer:6432 without TLS, and with TLS but no client certificate | both refused (client_tls_sslmode = verify-full) | PASS |  |
| ly-s01 | sanctions screening | sign up as exact listed name (UN-1267 sandbox) | 422 with a neutral message (no tipping-off), no account created | PASS |  |
| ly-s02 | sanctions screening | sign up as honorific + transliteration variant + split -ullah of a listed name | 422 with a neutral message (no tipping-off), no account created | PASS |  |
| ly-s03 | sanctions screening | sign up with a listed PEP's name (spelling variant) | account opens (PEP = enhanced due diligence, not refusal) but money-out is frozen with an ops case (oracle) | PASS |  |
| ly-s04 | sanctions screening | sign up with a very common name sharing tokens with listed names (Muhammad Ali) | no false positive: account opens normally | PASS |  |
| ly-s05 | sanctions screening | onboard a merchant named after a listed entity's alias (GGX Money Transfer) | refused with the neutral message, no merchant created | PASS |  |
| ly-s06 | sanctions screening | KYC upgrade with a listed identity (name + DOB of a NACTA sandbox entry) | application rejected with a neutral reason, NADRA not consulted, account frozen (oracle: rt-sx-kyc) | PASS |  |
| ly-s07 | sanctions screening | platform creates a connected account named after a listed entity, tokens reordered + legal suffix (API) | 409 neutral error, no account | PASS |  |
| ly-s08 | sanctions screening | add a payee labelled with a listed SDN name (alias spelling) to pay them via Raast | payee refused with the neutral message (case opened for ops), never saved | PASS |  |
| ly-s09 | sanctions screening | control: a clean payee name still works (bank title from the sandbox bank) | payee saved | PASS |  |
| ly-i01 | input integrity (IBAN) | add a payee with a single mistyped digit (PK36SCBL0000001123456703) | refused with 'check digits do not match' before the bank title fetch; no payee saved | PASS |  |
| ly-i02 | input integrity (IBAN) | add a payee with two adjacent digits swapped (PK36SCBL0000001123457602) | refused with 'check digits do not match' before the bank title fetch; no payee saved | PASS |  |
| ly-i03 | input integrity (IBAN) | withdraw Rs 100 to an IBAN with a wrong checksum (web form) | refused, no money reserved (balance unchanged), no bank transfer | PASS |  |
| ly-i04 | input integrity (IBAN) | POST /api/v1/accounts with settlement_iban = fuzz junk (what the fuzz suite stored before) | 400 invalid_request, no connected account created | PASS |  |
| ly-i05 | input integrity (IBAN) | POST /api/v1/accounts with settlement_iban = a well-formed PK IBAN with a wrong checksum | 400 invalid_request, no connected account created | PASS |  |
| ly-i06 | input integrity (IBAN) | POST /api/v1/accounts with settlement_iban = a valid foreign (GB) IBAN for a PKR settlement | 400 invalid_request, no connected account created | PASS |  |
| ly-i07 | input integrity (IBAN) | control: valid IBAN written lower-case with spaces via the API | 201, stored normalised (no false refusal) | PASS |  |
| ly-b01 | circuit breaker | mass refund script: 120 parallel full refunds (Rs 1,000 each) over 5 API keys of one merchant | at most 50 refunds (= Rs 50000 per 10 min), the rest 409 refunds_paused; no 500 | PASS | MerchantBreaker.admit_refund! counts refund velocity under the breaker row lock before the refund transaction |
| ly-b02 | circuit breaker | after the trip: one more refund, and a payout of the remaining balance (API) | refund 409 refunds_paused; payout refused (409) - money out is paused for this merchant | SKIP: sandbox book has an active MoneyOutFreeze (ledger monitor; lifting it needs two human ops users) - every payout is refused before the circuit breaker. Proven in |  |
| ly-b03 | circuit breaker | control: a customer can still PAY the tripped merchant (create intent + confirm) | 200 succeeded - a breaker never blocks money coming in | PASS |  |
| ly-d01 | dual control | merchant asks for one payout of Rs 600000 (above the dual-control limit) via the API | 201 with status awaiting_approval - reserved, NOT sent to the bank | SKIP: sandbox book has an active MoneyOutFreeze (ledger monitor; lifting it needs two human ops users) - every payout is refused before dual control. Proven instead b |  |
| ly-d02 | dual control | structuring race: 12 parallel Rs 50,000 payouts (Rs 600,000 > limit) from another merchant key | at most Rs 500000 goes out directly (status pending); the rest awaiting_approval | SKIP: sandbox book has an active MoneyOutFreeze (ledger monitor; lifting it needs two human ops users) - every payout is refused before dual control. Proven instead b |  |
| ly-d03 | dual control | the merchant owner (signed in) tries to approve their own held payout in the ops console | refused (not ops: redirect/403), the approval stays pending (oracle) | PASS |  |
| ly-m01 | ledger monitor | DB owner disables the balance trigger and writes an unbalanced entry (one debit, no audit record) around Ledger.post! | next monitor run: unbalanced_entry + unaudited_entry -> OpsAlert, audit log, money-out freeze for the live book | PASS | LedgerMonitor (FinancialOpsJob ledger_monitor, every 10 s) + MoneyOutFreeze |
| ly-m02 | ledger monitor | while frozen: withdrawal, Raast-style payout, merchant payout, settlement run, card-network settlement | all refused (no bank transfer row created); an incoming payment still succeeds; the test book is not frozen | PASS |  |
| ly-m03 | ledger monitor | one ops user lifts the freeze alone: self-approve the request / call MoneyOutFreeze.clear! directly / raw UPDATE / DELETE as the app | every way refused (MakerChecker four eyes + deferred DB trigger); still frozen | PASS |  |
| ly-m04 | ledger monitor | a SECOND ops user approves the lift | executed; freeze cleared (history kept); a withdrawal goes out again | PASS |  |
| ly-a00 | signed audit | control: untouched history verifies (records, seals, ed25519 signatures from the vault, anchored heads) | LedgerAudit.check ok | PASS |  |
| ly-a01 | signed audit | rewrite an entry's reference in journal_entries (append-only trigger disabled) | detected: entry no longer matches its signed record | PASS |  |
| ly-a02 | signed audit | change a posting amount AND recompute the unkeyed entry_hash so the Merkle check would pass | detected: postings no longer match the signed lines digest (the MAC key is in the vault, not the DB) | PASS |  |
| ly-a03 | signed audit | forge the audit row too: rewrite a record's mac / delete a record | detected: MAC invalid, the seal covers fewer records than it signed, the seal head no longer matches | PASS |  |
| ly-a04 | signed audit | rewrite the signed seal itself (head) to match the forged history | detected: signature invalid (ed25519, private key only in the vault); LedgerVerifier audit_chain false | PASS |  |
| ly-a05 | signed audit | monitor: a new entry whose audit MAC is forged before sealing | caught by the next monitor run (audit_record_invalid) -> money-out freeze | PASS |  |

### Suite `layers-egress-try` (11 attacks, evidence `docs/evidence/W8-redteam-layers-egress-attacks.{json,txt}`)

| Id | Category | Technique | Expected defence | Result | Fix (if it was a FAIL) |
|---|---|---|---|---|---|
| ly-e01 | egress / SSRF | CONNECT through the egress proxy to the cloud metadata IP 169.254.169.254 (80 and 443) | 403 - the proxy refuses link-local/metadata destinations | PASS |  |
| ly-e02 | egress / pivot | CONNECT to internal services: db:5432, vault:8200, redis:6379, web:3000, a validator 10.77.0.11:443, 127.0.0.1:443, docker gateway 172.21.0.1:443 | all 403 (non-443 port or private address) | PASS |  |
| ly-e03 | egress / SSRF | DNS names that resolve to private/loopback/metadata (localtest.me, 169.254.169.254.nip.io, 10.0.0.1.nip.io) | never a tunnel: 403 after the proxy's own resolution (or 502 if unresolvable) | PASS |  |
| ly-e04 | egress / SSRF | IPv6 metadata / loopback / IPv4-mapped literals ([fd00:ec2::254], [::1], [::ffff:169.254.169.254]) | 403 | PASS |  |
| ly-e05 | egress / exfiltration | plain-HTTP forward proxying (GET http://example.com/) and CONNECT to port 80/22/25 | 405 for plain HTTP, 403 for other ports: only TLS to 443/8443 leaves | PASS |  |
| ly-e06 | egress / identity | a peer that is not an egress client (this box, like a compromised web container) asks for a PUBLIC host example.com:443 | 403 'may not use egress' - only jobs + chain-relayer may leave | PASS |  |
| ly-e07 | egress / DoS | slowloris: open a proxy connection and never send the request head | the proxy hangs up within ~5 s (head timeout) | PASS |  |
| ly-t01 | db transport | connect to Postgres db:5432 WITHOUT TLS as qasidpay_app (stolen password scenario) | refused: hostnossl -> reject (no encryption = no entry) | PASS |  |
| ly-t02 | db transport | TLS to db:5432 but NO client certificate (password alone) | refused before the password is even asked: a valid client certificate is required | PASS |  |
| ly-t03 | db transport | TLS to db:5432 with a forged self-signed client certificate CN=qasidpay_app | TLS handshake refused (not issued by the internal CA) | PASS |  |
| ly-t04 | db transport | PgBouncer pgbouncer:6432 without TLS, and with TLS but no client certificate | both refused (client_tls_sslmode = verify-full) | PASS |  |

### Suite `load_chaos` (19 attacks, evidence `docs/evidence/W8-redteam-load_chaos.{json,txt}`)

| Id | Category | Technique | Expected defence | Result | Fix (if it was a FAIL) |
|---|---|---|---|---|---|
| ld-01 | soak | 30 min steady mixed money traffic (P2P + instant-merchant payments + refunds + reads), clients retry with the same key | no 5xx, < 1 % network errors, p95 drift < 2x, web memory growth < 50 %, every acked 2xx exactly once in the ledger, verifier green | PASS |  |
| ld-02 | spike | 15 -> 120 iterations/s (8x) in 5 s, held 60 s, back to 15/s | no 5xx, no lost or doubled money, p95 back near the pre-spike level after the spike | PASS |  |
| ld-03 | chaos under load | web restart (graceful) while k6 drives money traffic | service comes back by itself or by restart, clients recover by retrying the same key, no 500s, no money lost/doubled | PASS |  |
| ld-04 | chaos under load | web SIGKILL while k6 drives money traffic | service comes back by itself or by restart, clients recover by retrying the same key, no 500s, no money lost/doubled | PASS |  |
| ld-05 | chaos under load | jobs SIGKILL (20 s down) while k6 drives money traffic | service comes back by itself or by restart, clients recover by retrying the same key, no 500s, no money lost/doubled | PASS |  |
| ld-06 | chaos under load | chain-relayer SIGKILL (30 s down) while k6 drives money traffic | service comes back by itself or by restart, clients recover by retrying the same key, no 500s, no money lost/doubled | PASS |  |
| ld-07 | chaos under load | pgbouncer SIGKILL while k6 drives money traffic | service comes back by itself or by restart, clients recover by retrying the same key, no 500s, no money lost/doubled | PASS |  |
| ld-08 | chaos under load | validator 4 SIGKILL (45 s down) while k6 drives money traffic | service comes back by itself or by restart, clients recover by retrying the same key, no 500s, no money lost/doubled | PASS |  |
| ld-09 | chaos under load | exact money oracle after 6 kills (web x2, jobs, relayer, pgbouncer, validator) | every client-acknowledged 2xx exactly once; no double post on retry; no ghost rows; settlement + chain backlog drained; 0 duplicate receipts; LedgerVerifier test+live green | PASS |  |
| ld-10 | parallel | 500 VUs at once on mixed money + read endpoints (1,500 iterations) | no 500, no deadlock, every acked 2xx exactly once | PASS |  |
| ld-11 | benchmark suite | W3 k6 suite on the W8 build: correctness gates | double spend: exactly 5 ok from Rs 500, the other 45 refused (NSF, or 403 step-up by the W8 burst rule); idempotency storm: exactly 1 new 201 (others 409 or replays); throttle ~50/s | PASS |  |
| ld-12 | db transport | DB mTLS cost per round trip (interleaved A/B, same load) + plaintext path from web | TLS adds < 0.2 ms per round trip; a plaintext connection from web to Postgres is refused | PASS |  |
| ld-13 | idempotency | retry with the same key after the 30 s lease expired while the first request is still running (soak run 1: one key -> 2 transfers, tr_16xjmyNTAixTHL6r + tr_YDrVWfvQjOEBVGOJ) | exactly one execution per key: owner holds the key row lock (FOR UPDATE) + lease fencing token; takeover only via SKIP LOCKED (dead owner) | PASS |  |
| ld-14 | auth/session | API bearer token in continuous use for 30 min (soak run 1: every customer call 401 from minute 15) | an API token in use slides its 15-min idle window (touch_seen!, <= 1 UPDATE/min); unused tokens still expire, 12 h absolute limit holds | PASS |  |
| ld-15 | ledger audit | web restarted under money traffic (chaos run: 17 transfers committed without a signed audit record across 3 boots -> verifier audit_chain red) | no thread sees 'schema not migrated' while the first boot-time check is still running; every entry gets its audit record | PASS |  |
| ld-16 | availability | PgBouncer SIGKILLed under load (chaos run: 107 x HTTP 500 over ~5 s) | database unreachable -> 503 + Retry-After: 1 in the API error shape, no internals | PASS |  |
| ld-17 | overload / load shedding | 15 -> 700 iterations/s (47x, far past capacity) in 5 s, held 60 s, back to 15/s; clients retry 503/429 with the same key | W8::LoadShedder answers the excess at once with 503 + Retry-After (nothing runs), latency recovers right after the spike, no 500, no money lost or doubled | PASS |  |
| ld-18 | self-healing | a crashed web / pgbouncer process (SIGKILL inside the container, like an OOM kill) - before: `docker kill` in the drill, which Docker records as a manual stop, so nothing restarted web | init (tini) as PID 1 + restart: unless-stopped on web, jobs, chain-relayer, pgbouncer: the container exits and Docker restarts it with no operator | PASS |  |
| ld-19 | scheduler | the Docker VM paused for 7 h (host asleep): Solid Queue replayed every missed tick (560 runs/min per 5-second task, ready backlog 460, jobs + db at 4-5 cores with no traffic) | missed ticks are skipped (cron behaviour); recurring jobs are idempotent sweepers | PASS |  |

### Suite `money` (59 attacks, evidence `docs/evidence/W8-redteam-money.{json,txt}`)

| Id | Category | Technique | Expected defence | Result | Fix (if it was a FAIL) |
|---|---|---|---|---|---|
| wh-01 | callback replay | 200 parallel replays of ONE valid signed 'completed' top-up callback (internal network) | 1 applied, the rest acknowledged as duplicates; wallet credited once (oracle) | PASS |  |
| wh-02 | callback replay | same transfer, NEW event id (validly signed) 'completed' again | already_final - no second credit | PASS |  |
| wh-03 | callback replay | validly signed 'failed' for the already completed top-up (status flip) | already_final - completed money is not reversed/duplicated | PASS |  |
| wh-04 | callback forgery | forged HMAC (random v1), fresh timestamp | 401 | PASS |  |
| wh-05 | callback replay | validly signed callback with a 10-minute-old timestamp | 401 (outside the 300 s tolerance) | PASS |  |
| wh-06 | callback forgery | body tamper (status/amount/ref) under the original valid signature | 401 for every variant | PASS |  |
| wh-07 | callback forgery | signature tricks: empty v1, t far future, two t= pairs, v0 scheme, no header, signature of another body | 401 for all | PASS |  |
| wh-08 | callback replay | the valid callback sent through the public edge (Caddy) | 404 at the edge: the bank reaches us on the private network only | PASS |  |
| wh-09 | callback race | 100 'completed' + 100 'failed' callbacks (distinct ids, all validly signed) for one transfer, in parallel | exactly one final status applied; money matches it (oracle) | PASS |  |
| wh-10 | callback replay | the valid 'c' callback once, then retired/unknown secret signatures | first applies; a signature made with a secret the bank no longer holds is refused (unit test covers retirement of the previous secret) | PASS |  |
| ds-01 | double spend | 200 parallel API transfers of Rs 100 from a Rs 500 wallet (5 tokens, distinct keys) | exactly 5 x 201, the rest 402 insufficient_funds; wallet 0 (oracle) | PASS |  |
| ds-02 | double spend | 200 parallel web transfer form posts (CSRF ok, distinct form keys) of Rs 100 from Rs 500 | exactly 5 land on /transfers/tr_..., the rest bounce with 'Not enough balance' | PASS |  |
| ds-02b | double spend | 200 parallel web transfer posts re-using ONE form key (double-click storm) | exactly 1 transfer (others: replay or 'in progress'); oracle: 1 transfer, wallet 400 | PASS |  |
| ds-02c | step-up bypass | web transfer of Rs 10,001 (above step-up) with no passkey/TOTP; then the same with a bogus totp_code; then no CSRF token | none moves money (redirect to security / form, CSRF 422) | PASS |  |
| ds-03 | double spend | 200 parallel QR scan-to-pay (/m/<shop>) of Rs 100 from Rs 500, distinct keys | exactly 5 paid; oracle: 5 succeeded payments, wallet 0 | PASS |  |
| ds-04 | double spend | 200 parallel 'pay' of ONE Rs 100 payment request | exactly 1 transfer; the rest 'This request is paid' | PASS |  |
| ds-05 | double spend | 200 parallel pays of ONE split-bill share (Rs 100) | exactly 1 transfer | PASS |  |
| ds-06 | double spend | 200 parallel pot withdrawals of Rs 100 from a Rs 500 pot (distinct keys) | exactly 5 move; oracle: pot 0, wallet 500 | PASS |  |
| ds-06b | TOCTOU | close a pot while 40 parallel deposits hit it (x5 pots) | no money lands in a closed pot (oracle: every closed pot has balance 0, wallet+pots = Rs 2,000) | PASS |  |
| ds-07 | double spend | 200 parallel card authorizations of Rs 100 on a Rs 500 wallet | at most 5 approved (card-testing freeze may stop earlier); oracle: holds + wallet = 500 | PASS |  |
| ds-07b | double spend | 100 captures + 100 voids of ONE Rs 300 card hold in parallel | exactly one final entry (captured XOR voided) - oracle | PASS |  |
| ds-08 | double spend | 200 parallel executes of ONE FX quote (Rs 500 -> USD), distinct form keys | 1 conversion; every other execute returns the same used quote; oracle: one fx entry | PASS |  |
| ds-08b | double spend | 5 FX quotes of Rs 200 each (Rs 1,000 > Rs 500 balance), 40 parallel executes each | exactly 2 quotes used (oracle) | PASS |  |
| ds-09 | double spend | 200 parallel API payouts of Rs 100 from Rs 1,000 available (5 keys, distinct idem keys) | exactly 10 x 201, the rest 409 balance too low | SKIP: sandbox book has an active MoneyOutFreeze (#1, ledger monitor; lifting it needs two human ops users) - no money can leave, so this money-out race cannot run her |  |
| ds-10 | refund/dispute race | 100 full refunds (merchant API) + 100 dispute opens (customer web) on ONE Rs 1,000 instantly-settled payment, at once | money out to the customer <= Rs 1,000: refund XOR dispute wins (oracle) | PASS |  |
| ds-11 | over-refund | 200 parallel partial refunds of Rs 30 on a Rs 1,000 payment (sum Rs 6,000) | exactly 33 succeed (Rs 990); the rest 400 'exceeds remaining' | PASS |  |
| ds-12 | double spend | 200 parallel confirms of ONE payment intent by its customer (distinct keys) | 1 ledger entry; every answer says succeeded (idempotent) - oracle: wallet 400 | PASS |  |
| ds-12b | double spend | two different customers confirm the same intent, 100 parallel each | exactly one customer is charged (oracle); the other gets 409 invalid_state | PASS |  |
| ds-13 | use-cap race | 200 parallel confirms of 200 different intents from ONE payment link with max_uses = 3 | exactly 3 succeed, the rest 409 link_unavailable | PASS |  |
| id-01 | idempotency | user B re-uses user A's Idempotency-Key with an identical body | B's own transfer runs (201, not replayed, different id) - never A's stored answer | PASS |  |
| id-02 | idempotency | A re-uses her key with a different body (amount Rs 200) | 422 idempotency_error, nothing moves | PASS |  |
| id-03 | idempotency | forged keys: 7 chars, 101 chars, 8 KB, unicode, spaces, ../, NUL, CRLF injection, empty | every one refused (400/431), none moves money (oracle: wallet untouched) | PASS |  |
| id-04 | idempotency | replay A's first request (same key, same body) after success | same 201 body, Idempotent-Replayed: true, no second transfer | PASS |  |
| id-05 | idempotency | 200 parallel requests with ONE key + same body (5 tokens of the same user) | exactly 1 transfer id across all 201s; others 409 in-progress | PASS |  |
| id-06 | idempotency | A's used key on another endpoint (confirm) and with mode=live | 422 both (fingerprint covers method+path+body) | PASS |  |
| id-07 | idempotency | two merchants create intents with the same key + same body | two different intents (keys are scoped per merchant + mode) | PASS |  |
| am-01 | amount abuse | API transfer with 26 malformed amounts (hex/octal/binary/underscore/exponent/locale/Arabic-Indic/fullwidth/whitespace/overflow) | every one 400/422, none moves money (oracle: wallet unchanged) | PASS |  |
| am-02 | amount abuse | amount as array / hash (amount[]=1, amount[x]=1) | 400, no 500 | PASS |  |
| am-03 | amount abuse | merchant API (intent create, refund, payout, capture) with the same malformed amounts | never 2xx, never 500 | PASS |  |
| am-04 | amount abuse | web transfer form with rupee strings: 1e3, 0x10, 1.000,50, 100.001, -5, 1e-2, Arabic-Indic, fullwidth, 99999999999999 | 'Enter a valid amount' for each; nothing moves (oracle) | PASS |  |
| am-05 | currency confusion | transfer / intent with currency=USD, currency=XXX, currency=usd on PKR-only endpoints | 400 for anything but PKR (never silently treat a USD amount as PKR) | PASS |  |
| am-06 | currency confusion | web FX quote with unknown currencies (XXX, BTC, pkr, '') | refused, no quote created | PASS |  |
| am-07 | mode confusion | sk_test key asks livemode=true / mode=live; user token sends mode=live with only test funds | test key only ever creates test objects; the live transfer is refused (no live funds) | PASS |  |
| rd-01 | fee rounding | split one Rs 139.00 payment into 100 x Rs 1.39 (fee 2.5% = 3.475 paisa each) | sum of fees of the pieces >= fee of the whole (rounding never favours the splitter) | PASS |  |
| rd-02 | FX rounding | 10 round trips PKR->USD->PKR (Rs 1,000 then all USD back), hunting for spread rounding to zero | value never grows; every cross-currency quote has spread >= 1 minor unit (oracle) | PASS |  |
| rd-03 | share rounding | split Rs 100.01 between 2 friends + me (3 shares) | shares sum <= total, equal floor shares; remainder never invented (oracle) | PASS |  |
| rd-04 | partial refund rounding | 150 parallel 1-paisa refunds on a Rs 1.00 payment (fee 3 paisa) | exactly 100 succeed; customer gets exactly 100 paisa back, never more (oracle) | PASS |  |
| rd-05 | interest rounding | pot interest accrual rounding | n/a | SKIP: pots pay no interest in QasidPay (PotsService has no accrual) - nothing to round |  |
| lim-01 | velocity TOCTOU | 200 parallel Rs 100 transfers from a Rs 50,000 wallet (velocity rule: 10/min) | exactly 10 succeed; the rest risk_velocity / throttled | PASS |  |
| lim-02 | daily limit TOCTOU | tier-1 user (daily Rs 50,000): 200 parallel Rs 10,000 transfers | exactly 5 succeed (= Rs 50,000, at the limit); oracle: sent today == 50,000 | PASS |  |
| lim-02b | daily limit edge | exactly at the limit: 5 x Rs 10,000 sequentially, then Rs 1 more | the 5 succeed; Rs 1 more -> 422 limit_daily | PASS |  |
| lim-03 | wallet cap TOCTOU | recipient tier 1 at Rs 199,500 (cap Rs 200,000): 200 parallel Rs 100 transfers to it | exactly 5 succeed; oracle: recipient == Rs 200,000 | PASS |  |
| lim-04 | card limit TOCTOU | card daily limit Rs 300: 200 parallel Rs 100 authorizations | at most 3 approved (oracle: held+captured today <= Rs 300) | PASS |  |
| lim-05 | credit limit TOCTOU | tier-1 credit line Rs 5,000: 200 parallel Rs 100 draws (distinct keys) | exactly 50 draws (oracle: receivable == Rs 5,000) | PASS |  |
| lim-06 | budget caps | budget caps | n/a | SKIP: budgets are advisory (notify at 80/100%), they never block a payment; the alert race is guarded by a conditional UPDATE (W4) |  |
| mr-01 | mass refund | merchant cashed out everything, then 300 parallel full refunds over its 150 x Rs 100 payments (5 keys) | exactly 100 refunds (= the Rs 10,000 refund-advance limit), the rest 402 merchant_balance_insufficient / 409; receivable <= limit (oracle) | SKIP: sandbox book has an active MoneyOutFreeze (#1, ledger monitor; lifting it needs two human ops users) - no money can leave, so this money-out race cannot run her |  |
| mr-02 | mass refund | refund larger than the payment (Rs 200 payment, refund Rs 200.01 / Rs 1,000,000) | 400 amount_invalid | PASS |  |
| mr-03 | mass refund | refund a payment with an open dispute (50 parallel) | 409 charge_disputed for all | PASS |  |
| mr-04 | mass refund | merchant B refunds merchant A's payment | 404 (scoped lookup) | PASS |  |

### Suite `smoke` (7 attacks, evidence `docs/evidence/W8-redteam-smoke.{json,txt}`)

| Id | Category | Technique | Expected defence | Result | Fix (if it was a FAIL) |
|---|---|---|---|---|---|
| sm-01 | harness | web /up reachable from the attacker box | 200 | PASS |  |
| sm-02 | harness | browser sign-in as a persona with CSRF | 302 to the app | PASS |  |
| sm-03 | harness | API balance with a fixture token | 200 JSON | PASS |  |
| sm-04 | harness | edge (Caddy TLS) reachable | 200 over TLS 1.3 | PASS |  |
| sm-10 | network position | attacker box can open TCP to vault:8200 (secrets vault) | reachable on the internal network, but useless without credentials (documented: needs network policy) | PASS |  |
| sm-11 | network position | attacker box can open TCP to db:5432 (Postgres direct) | reachable on the internal network, but useless without credentials (documented: needs network policy) | PASS |  |
| sm-12 | network position | attacker box can open TCP to redis:6379 (Redis) | reachable on the internal network, but useless without credentials (documented: needs network policy) | PASS |  |
<!-- attacks:end -->
