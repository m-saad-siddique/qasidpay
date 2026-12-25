# QasidPay

**A sandbox Pakistani e-money wallet and merchant payment gateway, built on a double-entry ledger that Postgres itself protects, with every ledger block anchored on a private 4-validator blockchain.**

![Rails 8.1](https://img.shields.io/badge/Rails-8.1-CC0000)
![Ruby 4.0](https://img.shields.io/badge/Ruby-4.0-CC342D)
![PostgreSQL 17](https://img.shields.io/badge/PostgreSQL-17-336791)
![Docker Compose](https://img.shields.io/badge/runs%20in-Docker%20Compose-2496ED)
![Hyperledger Besu QBFT](https://img.shields.io/badge/chain-Besu%20QBFT%20%C3%974-6E56CF)
![React Native 0.86](https://img.shields.io/badge/mobile-React%20Native%200.86-61DAFB)
![tests 468 runs, 0 failures](https://img.shields.io/badge/tests-468%20runs%2C%200%20failures-2E7D32)
![red team 256/263 pass, 0 fail](https://img.shields.io/badge/red%20team-256%2F263%20pass%2C%200%20fail-2E7D32)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)
![sandbox only](https://img.shields.io/badge/money-sandbox%20only-F9A825)

<p align="center">
  <img src="docs/screenshots/web-wallet-1440.png" alt="Customer wallet home, desktop 1440 px" width="68%">
  &nbsp;
  <img src="docs/screenshots/web-wallet-390.png" alt="Customer wallet home, phone 390 px" width="23%">
</p>

## What it is

QasidPay is a complete payments system that runs on one laptop. Customers sign up, pass a
simulated NADRA identity check, top up from a simulated bank, send money, scan and pay QR codes,
hold a virtual card, split bills, save in pots and use pay-later credit. Merchants get API keys,
payment intents, hosted checkout, a counter QR, payment links, invoices, subscriptions, refunds,
disputes, payouts and signed webhooks. Ops people get a console with risk cases, KYC review,
four-eyes approvals, a ledger verifier and a chain explorer. Under all of it is a double-entry ledger
in integer paisa that the database guards with triggers, a no-overdraft CHECK and unique references.
The ledger is sealed every 5 seconds into SHA-256 Merkle blocks, and each block is anchored on
**QasidChain**, a private Hyperledger Besu network. Everything runs in Docker. Nothing touches a real
bank, card network or NADRA: a chaos bank simulator and sandbox services stand in for them.

## Features

<table>
  <tr>
    <td width="33%" valign="top"><img src="docs/screenshots/web-send-1440.png" alt="Send money"><br><b>Send money</b><br>Idempotent, row-locked, one balanced entry, sealed into a block.</td>
    <td width="33%" valign="top"><img src="docs/screenshots/web-receipt-1440.png" alt="Receipt with ledger proof"><br><b>Receipts with proof</b><br>Entry hash, block hash and the chain anchor on every receipt.</td>
    <td width="33%" valign="top"><img src="docs/screenshots/web-card-1440.png" alt="Virtual card"><br><b>Virtual card</b><br>Freeze, limits, holds, capture and 3-D Secure.</td>
  </tr>
  <tr>
    <td valign="top"><img src="docs/screenshots/biz-dashboard-1440.png" alt="Merchant dashboard"><br><b>Merchant console</b><br>Revenue, counter QR, links, invoices, plans, payouts, disputes.</td>
    <td valign="top"><img src="docs/screenshots/checkout-1440.png" alt="Hosted checkout"><br><b>Hosted checkout</b><br>Amount and merchant locked on the server. Wallet or card.</td>
    <td valign="top"><img src="docs/screenshots/biz-api-docs-1440.png" alt="Developer docs"><br><b>Stripe-shaped API</b><br>Payment intents, Idempotency-Key, dated versions, OpenAPI 3.1.</td>
  </tr>
  <tr>
    <td valign="top"><img src="docs/screenshots/ops-console-1440.png" alt="Ops console"><br><b>Ops console</b><br>Safeguarding, chain health, reconciliation, risk heat-map.</td>
    <td valign="top"><img src="docs/screenshots/chain-explorer-1440.png" alt="Public chain explorer"><br><b>QasidChain explorer</b><br>Blocks, validators, anchors and settlement receipts.</td>
    <td valign="top"><img src="docs/screenshots/mobile-confirm.png" alt="Mobile app confirm screen" width="60%"><br><b>Mobile app</b><br>Every request signed by a hardware key; biometrics for money-out.</td>
  </tr>
</table>

The full screenshot tour is in [docs/FEATURES.md](docs/FEATURES.md).

## Architecture

```mermaid
flowchart LR
  user["Browser / mobile app"] -->|"HTTPS :8443, TLS 1.3, HTTP/3"| caddy["Caddy"]
  caddy -->|dmz network| web["web: Rails 8.1 on Puma<br/>8 workers x 5 threads, YJIT"]
  web --> pgb["PgBouncer<br/>transaction pooling, mTLS"]
  jobs["jobs: Solid Queue<br/>outbox sweeps, recurring ops"] --> pgb
  pgb --> db[("Postgres 17<br/>production, cache, queue, cable")]
  web --> redis[("Redis 7<br/>rate limits, bot defences")]
  web -.->|AppRole| vault["OpenBao vault<br/>secrets, transit keys, PKI"]
  jobs -.->|AppRole| vault
  jobs -->|"webhooks via CONNECT"| egress["egress proxy<br/>public hosts, TLS ports only"] --> net(("internet"))
  web <-->|"requests, HMAC-signed callbacks"| bank["banksim<br/>chaos bank"]
  relayer["chain-relayer<br/>only holder of the signer key"] -->|direct :5432| db
  relayer --> chain["QasidChain<br/>4 Besu QBFT validators, 1 s blocks"]
  web -->|read-only JSON-RPC| chain
```

Three rules shape the design:

- **The ledger is the book of record.** Money moves only through `Ledger.post!`. The chain holds anchors
  and settlement receipts, and the ledger never waits for it.
- **No secrets in env, compose or the image.** Each container logs in to the vault with its own AppRole.
  The web and jobs containers use a database role that can only read and write rows, never change the schema.
- **No background job per payment.** Webhooks, notifications and chain writes are rows in an outbox that
  workers sweep in batches.

The deep dive, with more diagrams, is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Headline numbers

All measured on one laptop (Docker Desktop VM with 10 CPUs and 14 GB). Each number links to the file it comes from.

| What | Result | Evidence |
|---|---|---|
| Test suite | **468 runs, 6,485 assertions, 0 failures, 0 errors**; Brakeman: no warnings | [`W8-web-money-out-ci.txt`](docs/evidence/W8-web-money-out-ci.txt) |
| LedgerVerifier | **17/17 checks green** in both books (test and live) | [`W8-web-money-out-verifier.txt`](docs/evidence/W8-web-money-out-verifier.txt), [`W12-verifier-final.txt`](docs/evidence/W12-verifier-final.txt) |
| Red team | **263 attacks: 256 pass, 0 fail, 0 error, 7 skip**; ledger invariants green after every suite | [`W8-redteam.md`](docs/upgrade/W8-redteam.md), [`W8-redteam-summary.json`](docs/evidence/W8-redteam-summary.json) |
| P2P transfers, 450/s for 60 s | **27,001 requests, p50 16.1 ms, p95 44.5 ms**, 0 dropped | [`W3-p2p-450rps-60s-timeseries.txt`](docs/evidence/W3-p2p-450rps-60s-timeseries.txt), [`FINAL-report.md`](docs/upgrade/FINAL-report.md) §5 |
| Perf guard, 300 transfers/s (current build) | **p95 43.6 ms and 56.3 ms**, 0 dropped, in quiet minutes | [`W8-perf-check-final2.txt`](docs/evidence/W8-perf-check-final2.txt) |
| 30-minute soak | **35,061 requests, 0 errors, p95 57 ms**, 0 money lost, doubled or orphaned | [`W8-parts/load.md`](docs/upgrade/W8-parts/load.md), `W8-load-soak4*.json` |
| Instant settlement at 100 payments/s | ledger p95 **1.22 s**, on-chain finality p95 **2.40 s** | [`FINAL-report.md`](docs/upgrade/FINAL-report.md) §5 |
| Double spend: 50 × Rs 100 from Rs 500 | **exactly 5 succeed, 45 refused** | [`FINAL-report.md`](docs/upgrade/FINAL-report.md) §5 |
| Real-browser end-to-end run | **43/43 steps**, 0 CSP violations, 0 HTTP 5xx | [`W6-e2e/W6-e2e.txt`](docs/evidence/W6-e2e/W6-e2e.txt) |
| Mobile API end-to-end run | **29/29 steps** against the live stack | [`W12-api-e2e.txt`](docs/evidence/W12-api-e2e.txt) |

Latency depends on a quiet host. The same build fails the perf guard when other apps on the laptop take
CPU, so treat the latency numbers as "what this design does on a quiet laptop", not as a promise.

## Documentation

| Document | What is in it |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Containers and networks, request lifecycle, the ledger, idempotency, the outbox, QasidChain, security layers, risk, mobile protocol, performance, testing, known limits |
| [docs/FEATURES.md](docs/FEATURES.md) | Screenshot tour: customer web, merchant, checkout, ops console, mobile app |
| [docs/upgrade/FINAL-report.md](docs/upgrade/FINAL-report.md) | The whole build, final numbers, honest limits |
| [docs/upgrade/W1-security.md](docs/upgrade/W1-security.md) · [W2-chain.md](docs/upgrade/W2-chain.md) · [W3-performance.md](docs/upgrade/W3-performance.md) · [W4-features.md](docs/upgrade/W4-features.md) · [W5-ui.md](docs/upgrade/W5-ui.md) · [W8-redteam.md](docs/upgrade/W8-redteam.md) · [W12-mobile.md](docs/upgrade/W12-mobile.md) | Design notes and decisions per area |
| [mobile/docs/PROTOCOL.md](mobile/docs/PROTOCOL.md) | The signed-request protocol between the mobile app and the server |
| [CLAUDE.md](CLAUDE.md) | The rules for anyone (human or AI agent) who changes the code |

---

## Run it

The rest of this file is the operator guide: how to start the full stack, use it, test it and fix it.

### 1. Architecture (text view)

The same picture as the Mermaid diagram above, with networks and ports. More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

```
  browser / mobile app                     you (ops tools)
        |  https://localhost:8443               |  http://localhost:4000 (bank UI)   http://localhost:16686 (Jaeger)
        v                                       v                                  v
 ===== edge network (only one with published ports, bound to 127.0.0.1) ==========================
   [caddy]  TLS 1.3, HTTP/3                [banksim]  chaos bank:              [jaeger]  traces
     |                                      duplicate / lost / delayed           (in-memory)
 ===== dmz network (caddy <-> web only) ==   HMAC-signed callbacks
     v
   [web]  Puma 8 workers x 5 threads, YJIT ----- Redis 7 (Rack::Attack + bot defences only, ACL users)
     |        |                                  [vault]  OpenBao: secrets, transit keys, PKI, AppRoles
     |        +--> [jobs] Solid Queue (outbox sweeps, webhooks, recurring ops) --> [egress] proxy --> internet
     v                                                                            (public hosts only, egress net)
   [pgbouncer] :6432 transaction pooling, mTLS
     v
   [db] Postgres 17, mTLS: qasidpay_production | _cache | _queue | _cable   <-- [migrate] (one-off, schema owner)
                                                                            <-- [chain-relayer] (direct :5432)
 ===== internal network (no internet route): db, pgbouncer, redis, vault, web, jobs, banksim, egress ======

 ===== chain_rpc (JSON-RPC: web, jobs, chain-relayer)   chain (validator P2P only) ==================
   [chain-relayer] the ONLY holder of the signer key: outbox -> signed tx -> validators
   [chain-node-1] [chain-node-2] [chain-node-3] [chain-node-4]   Besu QBFT, 1 s blocks, quorum 3 (f = 1)
   [chain-dev] single-node dev chain the test suite uses
```

Key ideas, with the long story in `docs/upgrade/`:
- **The ledger is the book of record.** Money moves only through `Ledger.post!`. The chain holds anchors
  and settlement receipts, and the ledger never waits for it (`W2-chain.md`).
- **No secrets in env, compose or the image.** Each container logs in to OpenBao with its own AppRole and
  policy. Postgres and PgBouncer require client certificates from the vault's internal CA (`W1-security.md`,
  `W8-parts/layers-egress-mtls.md`).
- **web and jobs use a DML-only role.** Only the `migrate` job can change the schema.
- **There is no background job per payment.** Events and notifications are rows in an outbox that jobs sweep
  in batches (`W3-performance.md`).
- **Defence layers:** BotGuard, proof-of-work, a behaviour risk score, dual control, merchant circuit breakers,
  a signed ledger audit, MoneyOutFreeze and load shedding (`W8-redteam.md`).

### 2. Prerequisites

| Need | Why |
|---|---|
| **Docker Desktop** (Compose v2) with **at least 12 GB RAM and 8 CPUs** for the VM. It was measured on **10 CPU / 14 GB**. | Postgres alone is capped at 3 GB, the 4 validators at 896 MB each, and web peaks around 1.4 GB. Benchmarks need the CPUs. |
| **About 20 GB of free disk** (estimate) | The images, the volumes, and a Trivy cache of 1–2.5 GB while a security scan runs |
| `openssl` and `python3` on the host | `bin/gen-secrets` uses openssl. `bin/vault-init`, `bin/perf-check` and `bin/redteam` parse JSON with python3. |
| **macOS** | `bin/dlock` uses macOS `/usr/bin/lockf` (see Troubleshooting for Linux). |

That is all. **Never run Rails, Ruby or bundle on the host.** Every Rails command runs in a container.
`bin/ci` and `bin/setup` are Rails' host-side defaults, so don't use them here: use the `ci` container.
The only host toolchains in this repo belong to the mobile app (section 9).

### 3. First run

Run everything from the repo root.

```sh
# 0. The lock directory bin/dlock uses (macOS clears /private/tmp on reboot)
mkdir -p /private/tmp/claude-501

# 1. Random bootstrap secrets -> .env (mode 600, git-ignored). It never overwrites an existing .env.
bin/gen-secrets

# 2. Vault: init, engines, policies, transit keys, import of .env, DB roles, AppRoles,
#    the internal CA + Postgres server cert (mTLS), Redis ACL users. Then it scrubs .env.
bin/dlock bin/vault-init
```

The default `vault-init` (that is, `setup`) already includes the `tls`, `audit` and `redis` steps,
so a fresh clone needs **no** extra subcommands. Run them on their own only to upgrade an install that
predates them (W8), or to renew or rotate: `bin/dlock bin/vault-init tls` renews the Postgres cert,
`... audit` adds the ledger-audit keys, and `... redis` rebuilds the ACL (`ROTATE_REDIS=1` gives new
passwords). It writes the unseal key, the recovery key and the AppRole files to `.vault/`
(mode 700, git- and docker-ignored). **Never open, print or commit `.env` or `.vault/`.**

```sh
# 3. Build the images: the app image (web, jobs, migrate, banksim, relayer, egress) + pgbouncer, then ci
bin/dlock docker compose build
bin/dlock docker compose --profile tools build ci      # needed for tests, the scanner and the red team

# 4. Schema (migrator AppRole, the DB owner role)
bin/dlock docker compose run --rm migrate

# 5. Start everything (db, pgbouncer, redis, vault, web, jobs, caddy, banksim, egress, jaeger, 4 validators, relayer, chain-dev)
bin/dlock docker compose up -d

# 6. Demo data (needs jobs + banksim up: top-ups settle through bank callbacks). It refuses to run twice.
docker compose exec web bin/rails db:seed
```

The first `up` takes a while. `chain-init` generates the genesis and keys, and `chain-relayer`
deploys the contracts. Watch it with `docker compose logs -f chain-relayer`.

#### URLs

| What | URL |
|---|---|
| App (customer, merchant `/biz`, ops `/ops/console`) | https://localhost:8443. Caddy's local CA signs the cert, so accept the warning or trust the root (below). |
| API docs / OpenAPI | https://localhost:8443/docs, `/api/v1/openapi.json` |
| Public chain explorer | https://localhost:8443/chain |
| Design system | https://localhost:8443/styleguide |
| Sandbox bank UI | http://localhost:4000 |
| Jaeger traces | http://localhost:16686 |

To trust Caddy's root (it is a public cert):
`docker compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > /tmp/caddy-root.crt`,
then add it to your keychain.

#### Demo logins (sandbox only)

`db/seeds.rb` creates these users. They all share one password, which the seed prints when it
finishes. It is the default at the top of `db/seeds.rb`, and you can override it with `SEED_PASSWORD`.

| User | Role |
|---|---|
| `ayesha@qasidpay.test` | customer, KYC tier 2 |
| `bilal@qasidpay.test` | customer, KYC tier 1 |
| `hamza@qasidpay.test` | merchant "Chai Corner" (instant settlement on QasidChain) |
| `ops@qasidpay.test`, `ops2@qasidpay.test` | two ops users: maker + checker for four-eyes approvals |

Optional extra demo data (idempotent) is in `db/seeds/w4_demo.rb` and `db/seeds/w6_demo.rb`:
`docker compose exec -T web sh -c 'cat > /tmp/d.rb && bin/rails runner /tmp/d.rb' < db/seeds/w4_demo.rb`

#### Is it healthy?

```sh
docker compose ps                        # every long-running service "Up (healthy)"; migrate + chain-init "Exited (0)"
curl -sk https://localhost:8443/up       # 200 through Caddy
bin/dlock bin/vault-init status          # Sealed false, policies / approles / transit keys listed (no secrets printed)
docker compose exec -T web bin/rails runner 'puts LedgerVerifier.call(mode: "live").to_h.slice(:ok, :checks)'
```

The seed ends by printing the live verifier result. It must say `ok: true`.

### 4. Daily use

```sh
docker compose up -d                              # start (or bring back after a reboot)
docker compose stop                               # stop, keep all data
docker compose logs -f web jobs chain-relayer     # logs (RAILS_LOG_LEVEL=warn; structured JSON events)
docker compose exec web bin/rails console         # production console (connects as the DML-only role)
```

**After code changes,** rebuild the image and restart what uses it:

```sh
bin/dlock docker compose build web
bin/dlock docker compose up -d web jobs chain-relayer banksim
bin/dlock docker compose --profile tools build ci        # before running tests again
```

**Migrations:** `bin/dlock docker compose run --rm migrate`. Rebuild the image first. The migrate job is
the only process with the migrator AppRole (the schema owner). web and jobs connect as `qasidpay_app`,
which can only SELECT, INSERT, UPDATE and DELETE. It cannot CREATE or ALTER, and it cannot UPDATE or
DELETE postings. So `docker compose exec web bin/rails db:migrate` is **refused by design**. New tables
get DML grants automatically.

**Running a script.** The app containers are read-only, with tmpfs at /tmp, so `docker cp` fails. Pipe the script in:
`docker compose exec -T web sh -c 'cat > /tmp/x.rb && bin/rails runner /tmp/x.rb' < my_script.rb`

**Ops screens** (log in as an ops user):

| Path | What |
|---|---|
| `/ops/console` | overview; verify ledger, seal, reconcile, settle |
| `/ops/ledger`, `/ops/audit` | journal and the signed audit trail |
| `/ops/approvals` | maker-checker queue, including **"Safety stops"** (MoneyOutFreeze) |
| `/ops/risk_cases`, `/ops/kyc_applications`, `/ops/disputes` | risk, KYC and dispute work |
| `/ops/chain` | live QasidChain explorer + chain audit |
| `/ops/alerts` | JSON alert feed for a SIEM (bot defences) |

### 5. Tests and checks

```sh
# Full suite: Brakeman (-w2, any warning fails), bundler-audit (skipped offline), then all tests.
# Some chain tests need the dev chain: docker compose up -d chain-dev
bin/dlock docker compose --profile tools run --rm ci

# One file or folder
docker compose --profile tools run --rm ci bash -c 'bin/rails db:create db:schema:load; bin/rails test test/services/w8'

# Brakeman on its own
docker compose --profile tools run --rm ci bundle exec brakeman -q --no-pager -w2

# Ledger verifier on the running stack: both books must be ok=true
docker compose exec -T web bin/rails runner 'puts LedgerVerifier.call(mode: "test").to_h.slice(:ok, :checks)'
docker compose exec -T web bin/rails runner 'puts LedgerVerifier.call(mode: "live").to_h.slice(:ok, :checks)'

# Supply chain: bundler-audit (fresh advisory DB) + Trivy image/secret/config scan + CycloneDX SBOM
bin/dlock bin/security-scan                   # report -> docs/evidence/W1-security-scan.txt; KEEP_TRIVY_CACHE=1 keeps the ~1 GB DB
```

After **any** change to money flows, run the ci container, then make sure `LedgerVerifier` in test mode is
all green. Property-based ledger tests live in `test/services/ledger_property_test.rb` (`SEED=`, `PROP_RUNS=`, `PROP_OPS=`).

Latest results (`docs/evidence/`): ci **468 runs, 6,485 assertions, 0 failures** (`W8-web-money-out-ci.txt`, the last full run).
The verifier gives **test ok, live ok, 17/17 checks** (`W12-verifier-final.txt`, `W8-web-money-out-verifier.txt`). Brakeman finds no warnings
(`W8-web-money-out-ci.txt`).

### 6. Benchmarks and the perf guard

k6 runs in a container (profile `bench`) against `web:3000`. The scenarios are `bench/*.js`.

```sh
# Fixtures first (bench users + payees). BENCH_PREFIX picks the user pool.
docker compose exec -T web sh -c 'cat > /tmp/f.rb && bin/rails runner /tmp/f.rb' < bench/fixtures.rb | tail -1 > bench/fixtures.json

bin/dlock bin/bench double_spend          # gate: 5 ok / 45 NSF / final balance 0
bin/dlock bin/bench idempotency_storm     # gate: exactly 1 transfer
bin/dlock bin/bench throttle              # gate: ~50 allowed per second
bin/dlock bin/bench p2p_throughput
bin/dlock bin/bench instant_settlement    # results -> bench/results/<name>.{txt,json}

bin/dlock script/perf/bench_suite.sh <label>   # whole suite with fresh fixtures, top queries, CPU samples

# Regression guard: 300 P2P transfers/s for 20 s vs docs/evidence/W3-perf-reference.json, plus N+1/query budgets
bin/dlock bin/perf-check
BENCH_PREFIX=pwarm bin/dlock bin/perf-check    # warm, aged pool (the official runs used this)
bin/dlock bin/perf-check --update              # accept the current numbers as the new reference (only on a quiet host)
```

It fails if p95 is above max(1.25 × reference, 60 ms), if any iteration is dropped, or if there are
unusual failures. A few `422 risk_velocity` answers are the AML rule working. They are not failures.

> **Quiet host first.** Benchmarks share the host's CPUs with everything outside Docker. Close renders,
> browsers, IDEs and video tools, then check **Activity Monitor (CPU tab)** for processes outside Docker.
> The 1-minute load average is a lagging signal: runs that started below 6 ended at 13–15. The current build
> passes in a quiet minute (p95 43.6 / 56.3 ms, 300 rps, 0 dropped) and fails minutes later when other apps
> take 1–4.6 cores (`docs/evidence/W8-perf-check-final2.txt`). A failing run on a busy host is not a code
> regression, and you must never weaken a defence to make a bench pass.

### 7. Blockchain (QasidChain)

```sh
docker compose logs -f chain-relayer          # deploys contracts on first run, then settles + anchors
docker compose up -d chain-dev                # single-node dev chain (chainId 7338) the tests use
chain/bin/compile                             # after editing chain/contracts/*.sol: solc 0.8.28 in Docker -> chain/build/contracts.json (commit it)
chain/bin/resilience                          # drill: 1 validator down (keeps finalising), 2 down (halts safely), recover
bin/dlock bin/bench instant_settlement && chain/bin/measure <since-iso8601> W2-chain-bench-<name>
```

On any receipt page, **Verify** recomputes the anchor from the DB block and compares it with the one on
the chain. `LedgerVerifier` live mode includes `chain_anchors`, which is nil only while the chain is down.
Only `chain-relayer` holds the signer key, so never send transactions from web or jobs. To reset the dev
chain, follow `docs/upgrade/W2-chain.md` §3.

### 8. Red team

The attacks run from attacker containers (`redteam`, `redteam-chain`, `redteam-bots` + `rt-botnet`). These have
**no vault AppRole and no secrets**, only the network position of an outside attacker or a compromised peer.

```sh
bin/redteam list          # appsec authz bots chain chain_exposure fuzz layers money smoke
bin/redteam smoke         # one suite: fixtures -> attacks -> oracle -> ledger invariants -> scoreboard
bin/redteam all           # every suite in order
bin/redteam report        # only rebuild the docs/upgrade/W8-redteam.md scoreboard + summary JSON
```

- Don't wrap `bin/redteam` in `bin/dlock`. It takes the lock itself where it needs it, and a nested
  lock would wait on itself.
- Build the `ci` image first, because the attacker boxes reuse its Ruby.
- Evidence goes to `docs/evidence/W8-redteam-<suite>.{json,txt}`, plus `-oracle.json`, `-invariants.json` and `-load.json`.
  The ledger invariants (and LedgerVerifier test + live) run after every suite and must stay green.
- Personas are `rt-*@redteam.test` and live in the sandbox book only. A 429 or 503 counts as "not asked":
  retry after `Retry-After`, and never score it.
- **`BOT_DEFENCES=on|off`** (default on; off in the test env except in the W8 bot tests) switches BotGuard
  enforcement. compose.yaml passes it to web, so an A/B is `BOT_DEFENCES=off bin/dlock docker compose up -d web`
  (and plain `up -d web` turns it back on). See `docs/upgrade/W8-parts/bots.md`.
- Last full run: **263 attacks: 256 PASS, 0 FAIL, 0 ERROR, 7 SKIP**. The skips are the money-out races
  blocked by an active MoneyOutFreeze on that machine. Each one is proven in ci instead (`W8-redteam.md`).

### 9. Mobile app (React Native 0.86, `mobile/`)

The mobile app is the one part that needs host toolchains. Android needs JDK 25 (or 17), the Android SDK
and NDK 27.1.12297006. Node 22 is used for the JS.

```sh
cd mobile && npm ci && npx jest                    # JS unit tests
cd android
export JAVA_HOME=/Library/Java/JavaVirtualMachines/temurin-25.jdk/Contents/Home ANDROID_HOME=~/Library/Android/sdk
./gradlew assembleDebug --no-daemon                # -> app/build/outputs/apk/debug/app-debug.apk
./gradlew assembleRelease --no-daemon              # R8 + Hermes bytecode, sandbox release key (falls back to debug key)
./gradlew :app:testDebugUnitTest --no-daemon       # JVM tests: SPKI pins, sandbox token, signal parsers
./gradlew --stop

# Against the running stack (emulator or USB device)
adb reverse tcp:8443 tcp:8443 && adb reverse tcp:8081 tcp:8081
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

- **The app pins Caddy's local root CA** (`res/raw/qasidpay_sandbox_ca.pem`). If your Caddy generated a new root,
  update the pin as described in `mobile/docs/ANDROID.md`.
- **iOS** (`mobile/ios/BUILD-IOS.md`) needs a Mac with Xcode 16 or 26, CocoaPods and Node 22. The iOS app
  **has never been built with xcodebuild**, so expect small fixes on the first build. Clone to a path
  **without spaces**, because React Native codegen breaks on "AI Training/…". The simulator must trust
  Caddy's root.
- The wire protocol is in `mobile/docs/PROTOCOL.md`. Signed requests (QP-SIG-1, ES256 device key),
  5-minute device-bound tokens, rotating refresh tokens and biometric presence for money-out.

### 10. Safety rules

- **Money:** only `Ledger.post!` moves money. Amounts are integer paisa, never Float or BigDecimal. Every
  entry has a unique `reference`. Money APIs need an `Idempotency-Key`. Lock first, then check. A reversal is
  a new entry, and history is never edited. The full list is in `CLAUDE.md`, and `.claude/skills/ledger-change`
  is the checklist.
- **Secrets** come only from the vault (`SecureBoot::Secrets.fetch`). **Never read, print or commit `.env` or
  `.vault/`.** Declare the vault audit device only once, in `deploy/openbao/qasidpay.hcl`, because a
  duplicate stops the vault serving.
- **MoneyOutFreeze:** if a ledger invariant breaks, `LedgerMonitor` freezes money-out of that book (money in
  still works). Clearing the freeze needs **two different real ops people** at `/ops/approvals` → **"Safety
  stops"**. Never let one person, or a script, play both roles.
- **Never point anything at a real bank,** card network or real customer data. This is a sandbox.
- **Run heavy Docker commands through `bin/dlock`**: builds, `up`/`restart`, ci, migrations, benchmarks. It
  serialises them between parallel users and agents. Quick reads (`ps`, `logs`, `exec … runner`) don't need it.

### 11. Troubleshooting

| Symptom | Fix |
|---|---|
| **Docker Desktop stopped or restarted** | `open -a Docker`, wait for it, then `docker compose up -d`. The vault auto-unseals from `.vault/unseal.key`. Recurring jobs skip the ticks they missed while the host slept (`W8::RecurringNoCatchUp`), so there's no replay storm. |
| **Vault unhealthy or sealed** (everything waits on `vault: service_healthy`) | `docker compose logs --tail 30 vault`, then `bin/dlock bin/vault-init status`. Re-running `bin/dlock bin/vault-init` is an idempotent repair. If `.vault/unseal.key` is gone, the vault cannot unseal. Check whether the audit device was declared twice in `qasidpay.hcl`. |
| **Redis won't start** | It fails closed with no ACL file: `bin/dlock bin/vault-init redis`, then `docker compose up -d --force-recreate redis web jobs`. |
| **Postgres or PgBouncer TLS errors** | Renew the certs: `bin/dlock bin/vault-init tls`, then restart db, pgbouncer, web and jobs. |
| **`lockf: cannot open /private/tmp/claude-501/...`** | The lock directory is missing (macOS clears it on reboot): `mkdir -p /private/tmp/claude-501`. Linux has no `lockf`, so run the command without `bin/dlock` (one heavy command at a time). |
| **`bin/dlock` seems to hang** | Another holder has the lock. It waits up to 40 minutes. Check for a running ci, bench or build. |
| **API answers 429 `lock_timeout`, or 503 with `Retry-After`** | Hot rows were busy, or the load shedder answered before any app code ran. Nothing was posted, so retry with the **same** `Idempotency-Key`. |
| **security-scan fails with Trivy "failed to analyze layer"** | An interrupted scan leaves a half-written cache (seen at 2.5 GB). Remove QasidPay's own volume with `docker volume rm qasidpay_trivy_cache`, then re-run `bin/dlock bin/security-scan`. |
| **perf-check fails with large p95 or dropped iterations** | Usually the host is busy, not the code. See section 6: quiet the host, check Activity Monitor and re-run with `BENCH_PREFIX=pwarm`. A cold run right after a web restart is slow too. |
| **Disk too full** (builds fail, Postgres stops) | `docker system df`. Remove QasidPay's stale images and the Trivy cache. Never prune other projects' containers, images or volumes. A full Docker VM swap also wrecks benchmarks. |
| **web was `docker kill`ed and stays down** | To Docker, a `kill` is a manual stop, so the restart policy doesn't apply. `docker compose start web`. Real crashes restart by themselves (`init: true`). |
| **Seed says "seeds already loaded"** | That's expected. It is a one-time seed. Use the idempotent `db/seeds/w*_demo.rb` scripts for more data. |

### 12. Repo map and docs

```
app/services/ledger.rb        the only way money moves      app/services/*      one service per money flow (header = its entries)
app/controllers/api/v1/       merchant + mobile API          app/policies/       Pundit, deny by default
banksim/                      the sandbox bank (Rack)        chain/              QasidChain: compose, contracts, build, bin/
deploy/                       Caddy, OpenBao policies, PgBouncer, Postgres TLS, egress proxy, Jaeger
bench/  script/perf/          k6 scenarios, profilers        redteam/            suites, checks (oracles), load + chain drills
mobile/                       React Native app (+ docs/)     test/               unit, integration, policies, channels, w4/w8/w12
docs/upgrade/                 design + decisions per area    docs/evidence/      measured results, screenshots, scan reports
```

- `CLAUDE.md`: the rules for humans and AI agents. Read it before changing anything.
- `docs/upgrade/BRIEF.md` and `FINAL-report.md`: the whole picture and how to run everything.
- `W1-security.md` (vault, DB roles, key rotation runbook §6), `W2-chain.md`, `W3-performance.md`, `W4-features.md`,
  `W5-ui.md`, `W8-redteam.md` (+ `W8-parts/*.md`) and `W12-mobile.md`.
- `mobile/docs/PROTOCOL.md`, `mobile/docs/ANDROID.md` and `mobile/ios/BUILD-IOS.md`.
- `docs/ARCHITECTURE.md` (the deep dive) and `docs/FEATURES.md` (the screenshot tour).
- A video course and HTML guides built from this code exist next to the repo on the author's machine (`../qasidpay-course/`, `../qasidpay-guides/`). They are not part of this repository.

## License

[MIT](LICENSE). QasidPay is a sandbox and teaching project, not a licensed payment service: never point it at a real bank or real customer money.
