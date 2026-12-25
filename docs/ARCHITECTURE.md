# QasidPay architecture

This document explains how QasidPay is built and why. It is written for engineers who want to
understand the design or reuse parts of it. Every number in it comes from a file in this
repository, which is named next to the number. The design notes per area are in
[`docs/upgrade/`](upgrade/), and the measured results are in [`docs/evidence/`](evidence/).

QasidPay is a **sandbox**. It has no banking licence, and it talks to no real bank, card network or
identity service. Section 12 lists what a real deployment would change.

**Contents**

1. [System context](#1-system-context)
2. [Containers and networks](#2-containers-and-networks)
3. [Request lifecycle](#3-request-lifecycle)
4. [The double-entry ledger](#4-the-double-entry-ledger)
5. [Idempotency and the fencing lease](#5-idempotency-and-the-fencing-lease)
6. [The outbox: the ledger never waits](#6-the-outbox-the-ledger-never-waits)
7. [QasidChain: anchoring and instant settlement](#7-qasidchain-anchoring-and-instant-settlement)
8. [Security layers](#8-security-layers)
9. [Risk, AML and sanctions](#9-risk-aml-and-sanctions)
10. [Mobile app security protocol](#10-mobile-app-security-protocol)
11. [Performance design](#11-performance-design)
12. [Testing and the red team](#12-testing-and-the-red-team)
13. [Known limits and what production would change](#13-known-limits-and-what-production-would-change)

---

## 1. System context

```mermaid
flowchart TB
  customer["Customer<br/>web or mobile app"]
  merchant["Merchant<br/>web console or API"]
  ops["Ops staff<br/>console, two people for risky actions"]
  public["Anyone<br/>public chain explorer"]

  subgraph qp["QasidPay (Docker Compose)"]
    app["Wallet, gateway and ops console<br/>Rails 8.1, Postgres 17"]
    chain["QasidChain<br/>4 Besu QBFT validators"]
  end

  bank["banksim<br/>sandbox bank: collections, payouts, Raast titles,<br/>billers, NADRA Verisys + biometric check"]
  sims["In-app sandbox services<br/>card network, FX rates, STR filing"]
  hooks["Merchant webhook receivers<br/>on the internet"]

  customer --> app
  merchant --> app
  ops --> app
  public --> app
  app <--> bank
  app --- sims
  app --> chain
  app -->|signed webhooks| hooks
```

Four kinds of user reach one Rails application through one TLS edge. The application keeps the
books in Postgres and writes a tamper-evident copy of their fingerprints to its own blockchain. The
bank simulator (`banksim/`) behaves like a difficult real bank: it can send callbacks twice, lose
them or send them late, and it signs every callback with HMAC.

## 2. Containers and networks

```mermaid
flowchart LR
  subgraph edge["edge network (only published ports, bound to 127.0.0.1)"]
    caddy["caddy<br/>TLS 1.3 only, HTTP/3<br/>:8443"]
    banksim["banksim<br/>:4000"]
    jaeger["jaeger<br/>traces :16686"]
  end

  subgraph dmz["dmz network"]
    web["web<br/>Puma 8 workers x 5 threads, YJIT"]
  end

  subgraph internal["internal network (no route to the internet)"]
    jobs["jobs<br/>Solid Queue"]
    pgbouncer["pgbouncer :6432<br/>transaction pooling, mTLS"]
    db[("db: Postgres 17, mTLS<br/>qasidpay_production<br/>qasidpay_production_cache<br/>qasidpay_production_queue<br/>qasidpay_production_cable")]
    redis[("redis 7<br/>ACL users")]
    vault["vault: OpenBao<br/>KV secrets, transit keys, PKI, AppRoles"]
    migrate["migrate<br/>one-off, schema owner"]
  end

  subgraph egressnet["egress network"]
    egress["egress<br/>CONNECT proxy"]
  end

  subgraph chainrpc["chain_rpc network (JSON-RPC)"]
    relayer["chain-relayer<br/>only holder of the signer key"]
    n1["chain-node-1"]
    n2["chain-node-2"]
    n3["chain-node-3"]
    n4["chain-node-4"]
  end

  caddy --> web
  web --> pgbouncer
  jobs --> pgbouncer
  pgbouncer --> db
  migrate --> db
  relayer -->|"direct :5432 (needs a session)"| db
  web --> redis
  web -.-> vault
  jobs -.-> vault
  relayer -.-> vault
  jobs --> egress
  web <--> banksim
  relayer --> n1
  web -->|read only| n2
  n1 <-.->|"chain network: P2P only"| n2
  n2 <-.-> n3
  n3 <-.-> n4
```

A container can sit on more than one network. The table is the exact membership from
`compose.yaml` and `chain/compose.yaml`:

| Service | Networks | Role |
|---|---|---|
| `caddy` | edge, dmz | The only way in. TLS 1.3 only, key exchange `x25519mlkem768` (post-quantum hybrid) first, HTTP/1.1, 2 and 3. Stamps `X-Request-Start` for the load shedder. |
| `web` | internal, dmz, chain_rpc | Rails: customer, merchant (`/biz`), ops (`/ops`), API (`/api/v1`), mobile API, public explorer. Not on the edge network. |
| `jobs` | internal, chain_rpc | Solid Queue workers and the recurring tasks in `config/recurring.yml`. |
| `chain-relayer` | internal, chain_rpc | Settles instant payments, writes anchors and receipts to the chain. Same image as `jobs`. |
| `pgbouncer` | internal | Transaction pooling in front of Postgres. Client certificates required. |
| `db` | internal | Postgres 17 with four databases: the main one plus Solid Cache, Solid Queue and Solid Cable. Client certificates required. |
| `redis` | internal | Rack::Attack counters and bot-defence state only. Default user off; ACL users from the vault. |
| `vault` | internal | OpenBao. One AppRole and policy per workload (`deploy/openbao/policies/`: app, banksim, chain, ci, migrator, pgbouncer). |
| `egress` | internal, egress | The only way out to the internet, used for merchant webhooks (section 8). |
| `banksim` | internal, edge | The sandbox bank, with its own UI on `localhost:4000`. |
| `jaeger` | internal, edge | OpenTelemetry trace viewer on `localhost:16686`. |
| `chain-node-1..4` | chain, chain_rpc | Besu QBFT validators. P2P on `chain`, JSON-RPC on `chain_rpc`. |
| `migrate` | internal | One-off job. The only process with the schema-owner role. |

**Why it is split this way.**

- `web` has no route to the internet. If an attacker gets code execution in `web`, they still cannot
  call out except through the egress proxy, which refuses private and metadata addresses.
- `web` and `jobs` connect to Postgres as `qasidpay_app`, which can only select, insert, update and
  delete rows. It cannot change the schema. Database triggers stop it from updating or deleting ledger
  rows. Only the `migrate` job has the schema-owner role.
- Validator RPC sits on its own network. The red team found that the RPC was first reachable from the
  shared internal network, so it was moved (`W8-redteam.md`, finding 23).

## 3. Request lifecycle

A money-moving API call, for example `POST /api/v1/transfers`, passes these layers in order:

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant E as Caddy
  participant M as Rack middleware
  participant R as Rails controller
  participant I as Idempotency
  participant S as Service
  participant L as Ledger.post!
  participant P as Postgres

  C->>E: POST /api/v1/transfers + Idempotency-Key
  E->>M: TLS ended, X-Request-Start stamped
  Note over M: 1 StripUntrustedForwarded<br/>2 LoadShedder (503 + Retry-After when queued too long)<br/>3 RackBadRequestGuard<br/>4 OpenTelemetry, Rails stack, Rack::Attack
  M->>R: request
  Note over R: authenticate, ApiParamGuard (scalars only),<br/>MinorUnits.parse! for amounts, Pundit policy
  R->>I: idempotent(...)
  I->>P: claim key row, lock it FOR UPDATE
  I->>S: run the block once
  S->>P: lock payer and payee rows (ascending id)
  Note over S: limits, AML velocity, BehaviourRisk score,<br/>DualControl, MoneyOutFreeze: all under the lock
  S->>L: post!(kind, reference, lines)
  L->>P: journal entry + postings (+ LedgerAudit record)
  L-->>S: entry
  S->>P: Event.emit! (outbox row, same transaction)
  I->>P: store response with the key, COMMIT
  R-->>C: 201 + body
```

Details that matter:

- **Middleware order.** The four custom middlewares are inserted at position 0 by their initializers
  (`config/initializers/w8_*.rb`, `opentelemetry.rb`). `W8::StripUntrustedForwarded` ends up outermost: it
  deletes `X-Forwarded-*` and similar headers from any peer that is not Caddy, so nobody inside the Docker
  network can fake a client IP (`W8-parts/appsec.md`, finding rl-02). `W8::LoadShedder` comes next, so a shed
  request costs microseconds and runs no app code. A shed request ran nothing, so the client retries with
  the same Idempotency-Key.
- **One error shape.** Under `/api/`, `W8::ApiErrorsApp` turns every error into one JSON shape. A lock
  timeout becomes 429 with `Retry-After`; a lost database connection becomes 503.
- **Lock first, then check.** Limits and balances are checked after the row locks are taken, inside the same
  transaction. The red team proved why: with the velocity check outside the lock, 46 transfers got through
  a 10-per-minute rule (`W8-redteam.md`, finding 5).
- **Web forms** use the same services. They add CSRF protection, step-up (`step_up_ok?`) and `run_once`
  against double submits.

## 4. The double-entry ledger

### The rules

Every movement of money is one **journal entry** with two or more **postings**. Debits equal credits.
Amounts are integers in paisa (1 rupee = 100 paisa). There is no Float and no BigDecimal in the ledger.

```mermaid
flowchart TB
  call["Ledger.post!(kind:, mode:, reference:, lines:)"] --> v["validate: integers, positive, same mode"]
  v --> sp["SAVEPOINT (transaction requires_new)"]
  sp --> lock["SELECT ... FOR UPDATE on balance-tracked accounts<br/>in ascending id order: no deadlocks"]
  lock --> od["compute new balances<br/>refuse overdraft before writing"]
  od --> hot["hot accounts: credits take no lock<br/>debits take pg_advisory_xact_lock"]
  hot --> write["INSERT journal_entry with entry_hash = SHA-256 of the canonical entry<br/>INSERT postings"]
  write --> audit["INSERT ledger_audit_record (HMAC, same transaction)"]
  audit --> commit["COMMIT: deferred trigger checks the entry balances"]
```

Each guarantee is enforced twice, once in Ruby and once in the database (`app/services/ledger.rb`,
`db/structure.sql`):

| Guarantee | In Ruby | In Postgres |
|---|---|---|
| Debits equal credits | `validate!` | deferred constraint trigger `journal_entries_balanced` |
| No overdraft | check under the row lock | `CHECK (allow_negative OR balance_minor >= 0)` on `accounts` |
| Exactly once | unique business `reference` per entry | `UNIQUE (mode, reference)` |
| History is never edited | no update code path exists | `BEFORE UPDATE OR DELETE` triggers on `postings`, `journal_entries`, `ledger_blocks`, `balance_checkpoints`, `audit_logs`, `ledger_audit_records`, `ledger_audit_seals`, `screening_results` |
| A reversal is a new entry | `MakerChecker` reversal flow | the append-only triggers above |

There are two books, `live` and `test` (the sandbox). They never mix. Multi-currency entries must
balance **per currency**, and money owed in each currency is safeguarded by a trust account in that
currency (`bank:trust:<mode>:<CUR>`).

![The ops ledger page: append-only entries, each with its block number, and the system accounts](screenshots/ops-ledger-1440.png)

### Sealing into Merkle blocks

`LedgerSealJob` runs every 5 seconds (`config/recurring.yml`). Under an advisory lock it takes all
unsealed entries (at most 20,000), computes the SHA-256 Merkle root of their `entry_hash` values and
writes a `ledger_block`:

```
block_hash = SHA-256(height, mode, prev_hash, merkle_root, entries_count, sealed_at, audit_head)
```

Each block links to the previous one by `prev_hash`, so changing any old posting changes its entry hash,
the Merkle root, the block hash and every later block. A receipt carries the Merkle proof for its entry,
and anyone can check it with `GET /api/v1/ledger/receipts/<entry hash>`.

![A customer receipt with "Proof on the ledger": posted, sealed in block #11, anchored on QasidChain](screenshots/web-receipt-1440.png)

### Hot accounts and balance checkpoints

A busy merchant's pending account receives thousands of credits. Locking its row for each one would
serialise all payments to that merchant. So hot accounts have `track_balance: false`:

- credits take **no lock**;
- debits take `pg_advisory_xact_lock` on the account and check the real balance under it;
- the balance is read as **latest checkpoint + the postings after it**. `BalanceCheckpointJob` writes a new
  checkpoint every 5 seconds. The boundary is a transaction-id horizon (a trigger stamps `postings.txid`),
  never a posting id or time, so a slow transaction can never fall into a gap.

With 113,868 postings on one account, reading its balance went from 38.7 ms to 0.2 ms
(`FINAL-report.md` §5).

### LedgerVerifier: 17 checks

`LedgerVerifier.call(mode:)` (`app/services/ledger_verifier.rb`) re-derives the books from raw rows. Ops
run it from the console; the red team runs it after every suite.

| # | Check | What it proves |
|---|---|---|
| 1 | `entry_hashes` | every entry hash recomputes from its postings (nothing edited) |
| 2 | `chain` | Merkle roots, `prev_hash` links and block hashes all recompute |
| 3 | `trial_balance` | total debits equal total credits |
| 4 | `balances` | every cached balance equals the sum of its postings |
| 5 | `safeguarding` | money at the bank covers everything owed to customers (PKR) |
| 6 | `no_ghost_records` | every completed transfer and refund has its journal entry |
| 7 | `instant_settlement` | nothing stuck "due" for over 2 minutes; every settled payment has its entry |
| 8 | `chain_anchors` | every sealed block is anchored and the on-chain hash matches (skipped, not failed, while the chain is down) |
| 9 | `settlement_batches_linked` | every paying, paid or failed settlement batch points at its bank transfer |
| 10 | `balance_checkpoints` | the latest checkpoint of every hot account equals its re-summed postings |
| 11 | `trial_balance_per_currency` | each currency balances on its own |
| 12 | `safeguarding_fx` | foreign-currency money owed is covered in that currency |
| 13 | `auth_holds` | the card-authorisation hold account equals the open authorisations |
| 14 | `dispute_holds` | the dispute hold account equals the open disputes |
| 15 | `w4_records_linked` | every used FX quote and marketplace transfer has its entry |
| 16 | `canary_accounts` | decoy accounts were never touched, or every touch was acknowledged by ops |
| 17 | `audit_chain` | every entry has a signed audit record that matches it, and the seals link and verify |

Latest result: **test ok, live ok, 17/17 each** (`docs/evidence/W8-web-money-out-verifier.txt`). The
test book held 1,103,496 entries in 4,144 blocks at that point.

![Ops overview: safeguarding at 100.2 %, ledger chain health per block, reconciliation, risk heat-map](screenshots/ops-console-1440.png)

### Continuous monitoring

`LedgerMonitor` runs every 10 seconds (two seal intervals) and reads only what is new since its last
run. When an invariant breaks, `MoneyOutFreeze` stops money **leaving** that book. Money coming in still
works. A database trigger requires two different ops users to clear a freeze, at `/ops/approvals` →
"Safety stops". This control has fired for real: a measurement script once committed 600 entries without
audit records, and the monitor froze sandbox money-out within 10 seconds (`W8-redteam.md`, open items).

## 5. Idempotency and the fencing lease

Every money-moving API call needs an `Idempotency-Key`. The model is Stripe's: the first call runs, and a
retry with the same key gets the stored answer. The difficult case is a retry that arrives while the first
call is still running.

```mermaid
sequenceDiagram
  participant A as Request A (first)
  participant B as Request B (retry, same key)
  participant K as idempotency_keys row

  A->>K: claim: status started, locked_until = lease 1
  A->>K: SELECT ... FOR UPDATE where lease = lease 1
  Note over A: runs the transfer (slow: over 30 s)
  B->>K: lease expired? try takeover with FOR UPDATE SKIP LOCKED
  K-->>B: row is locked by A: skipped
  B-->>B: answer 409 (in progress), run nothing
  A->>K: store response, status finished, COMMIT
  B->>K: retry later
  K-->>B: stored response (replayed: true)
```

How it works (`app/services/idempotency.rb`):

- The owner's transaction locks the key row for its whole run. The 30-second lease is only a hint.
- A takeover must win that row lock with `SKIP LOCKED`, so it never waits. The row is free only when the owner
  committed (then the retry replays the answer) or died (its transaction rolled back, so running again is safe).
- A takeover writes a new lease value. The old owner re-checks its own lease when it locks the row, so a stale
  owner can never commit over a new one. This is the **fencing token**.
- Same key with a different body answers 422. A 5xx is never stored, so the client can retry.
- Finished keys are kept for 24 hours, then deleted in batches.

This replaced a lease-only design. Under load, a transfer took over 30 seconds, the retry took the
"expired" key and both committed: one key, two transfers (`W8-redteam.md`, finding 32, now covered by
`test/services/w8/load_idempotency_test.rb`).

The unique business `reference` on every journal entry is the last line of defence behind this.

## 6. The outbox: the ledger never waits

A payment must not wait for a webhook, a push notification or a blockchain. So the request only
**inserts rows**, in the same transaction as the money:

```mermaid
flowchart LR
  subgraph tx["one database transaction"]
    post["Ledger.post!"]
    ev["Event.emit!<br/>(events row)"]
    no["Notification.notify!<br/>(notifications row)"]
    cs["chain_settlements leg<br/>chain_anchors row"]
  end
  tx -->|COMMIT| done["201 to the client"]
  ev --> ob["OutboxJob<br/>every 5 s, batches"]
  ob --> wh["WebhookEndpointJob<br/>in order per object"]
  wh -->|via egress proxy| merchant["merchant endpoint<br/>HMAC-SHA256 signed"]
  no --> live["live UI refresh<br/>Turbo Streams"]
  no --> push["MobilePushJob<br/>every 5 s, batches"]
  cs --> rel["chain-relayer"]
  rel --> chain["QasidChain"]
```

- Nothing is lost: the rows commit with the money, or not at all.
- Nothing is sent for money that rolled back.
- Background jobs per payment went from 3 to 0 (`FINAL-report.md` §5).
- Webhooks are signed with HMAC-SHA256, retried with exponential back-off and delivered at least once, so
  receivers dedupe on the event id.
- If the chain is down, money still moves. Receipts and anchors queue up and are written in order, with no
  duplicates, when it comes back. The chain resilience drill shows this: with 2 of 4 validators down the
  chain halts, the ledger still settled 5 of 5 payments at once, and the receipts were written after recovery
  with 0 duplicate references or anchors (`FINAL-report.md` §5).

Tracing follows the same path. A payment's trace context is stored on the row, and the relayer and jobs
continue it, so one payment shows as one trace across web, relayer and jobs (106 spans in
`docs/evidence/W6-trace-payment.txt`).

## 7. QasidChain: anchoring and instant settlement

QasidChain is a private, permissioned Ethereum-compatible network: 4 Hyperledger Besu validators running
QBFT consensus, 1-second blocks, zero gas, node and account allowlists (`docs/upgrade/W2-chain.md`). QBFT
tolerates one faulty validator out of four, and a block is final once sealed: there are no reorganisations.

It does two jobs:

1. **Anchoring.** Every sealed ledger block's hash goes on chain. If anyone rewrites history in Postgres,
   the hashes no longer match, and both the verifier and the relayer notice.
2. **Settlement receipts.** Merchants on instant settlement are paid out of their pending balance the moment
   a customer pays, and each settlement gets an on-chain receipt.

### Contracts (`chain/contracts/`)

| Contract | What it does |
|---|---|
| `LedgerAnchor.sol` | `anchor(mode, height, blockHash, prevHash, merkleRoot, n, sealedAt)`. Rejects gaps (`HeightOutOfOrder`), forks (`PrevHashMismatch`) and duplicates. |
| `InstantSettlement.sol` | `recordBatch(Leg[])`: up to 150 settlement legs per transaction. `ref = sha256(mode:reference)`, so a replayed identical leg emits `SettlementDuplicate` and a conflicting one reverts. |
| `Operated.sol` | Owner plus an operator allowlist. Only the QasidPay operator key may write. |

### Instant settlement

```mermaid
sequenceDiagram
  autonumber
  participant C as Customer
  participant W as web
  participant DB as Postgres
  participant R as chain-relayer
  participant V as 4 validators

  C->>W: pay Chai Corner Rs 1,250
  W->>DB: Ledger.post! payment, settlement_state = due, NOTIFY
  W-->>C: paid (the customer never waits for the chain)
  DB-->>R: NOTIFY (30 s ChainSweepJob is the safety net)
  R->>DB: post settle:instant:pi_id (merchant pending to settled, net of fee)<br/>+ chain_settlements leg, same transaction
  R->>R: batch up to 150 legs, sign tx (nonce under advisory lock)
  R->>DB: store signed raw tx BEFORE broadcast
  R->>V: eth_sendRawTransaction (fails over across nodes)
  V-->>R: included in a sealed QBFT block: final
  R->>DB: receipt confirmed, finality_ms stored
```

Design choices (`W2-chain.md`):

- **One signer, one writer.** Only `chain-relayer` holds the signer key. It holds an advisory leader lock,
  re-checked every 2 seconds, so there is one nonce sequence and never two writers.
- **Store before send.** The signed transaction is stored before it is broadcast. A resend sends the
  identical bytes, so it cannot write twice.
- **Pure Ruby.** Keccak, RLP, secp256k1 and EIP-155 signing are about 600 lines on top of OpenSSL, with no new gems.
- **Audit, not trust.** `Anchorer#audit!` re-hashes the live ledger block, not a stored copy. If a block was
  rewritten after its anchor confirmed, it freezes that book (`W8-redteam.md`, finding 25).

Measured at 100 payments per second on a quiet host: ledger settlement p95 **1.22 s**, on-chain finality
p95 **2.40 s**, settler throughput **166 per second** (`FINAL-report.md` §5).

![Ops view of QasidChain: finalized block, 4/4 validators, anchoring lag, settlement receipts](screenshots/ops-chain-1440.png)

![A public block page: QBFT finality, proposer, and the settlement legs (amounts hidden from the public)](screenshots/chain-block-1440.png)

## 8. Security layers

```mermaid
flowchart TB
  subgraph L1["Edge"]
    a1["Caddy: TLS 1.3 only, x25519mlkem768, HTTP/3"]
    a2["strict CSP (no inline script or style), CSP reports"]
  end
  subgraph L2["Before the app"]
    b1["StripUntrustedForwarded: only Caddy may set the client IP"]
    b2["LoadShedder: 503 before any app code"]
    b3["Rack::Attack throttles, BotGuard blocks"]
  end
  subgraph L3["Identity"]
    c1["passkeys (WebAuthn), TOTP, sessions: 15 min idle / 12 h absolute"]
    c2["step-up bound to amount + payee"]
    c3["PowGate, BehaviourRisk score"]
  end
  subgraph L4["Authorisation"]
    d1["Pundit policies, deny by default, 404 for others' records"]
    d2["maker-checker: four eyes for risky ops actions"]
  end
  subgraph L5["Money controls"]
    e1["DualControl: payouts and withdrawals of Rs 500,000 or more"]
    e2["MerchantBreaker: pauses refunds and payouts on refund velocity"]
    e3["MoneyOutFreeze on a broken invariant"]
  end
  subgraph L6["Data"]
    f1["OpenBao: AppRole per container, transit keys"]
    f2["Active Record encryption for PII, per-user keys, crypto-shredding"]
    f3["LedgerAudit: HMAC per entry, signed seals"]
  end
  subgraph L7["Infrastructure"]
    g1["mTLS to Postgres and PgBouncer"]
    g2["Redis ACL users"]
    g3["egress proxy: the only way out"]
  end
  L1 --> L2 --> L3 --> L4 --> L5 --> L6 --> L7
```

| Layer | Where | What it does |
|---|---|---|
| Vault and AppRoles | `deploy/openbao/`, `SecureBoot::Secrets` | No secrets in env, compose or the image. Each container logs in with its own AppRole and policy. Card numbers use transit envelope encryption. Rotation commands for every key are in `W1-security.md` §6. |
| Least-privilege DB roles | `bin/vault-init` | Runtime role is DML only; ledger rows are append-only by trigger; only `migrate` can change the schema. |
| mTLS | Postgres, PgBouncer | Client certificates from the vault's internal CA (`verify-full`). Plaintext is refused. Measured cost about 0.025 ms per round trip (`W8-redteam.md`). |
| CSP | `content_security_policy.rb` | No inline `<script>` or `style=`. All JavaScript is Stimulus controllers. |
| Encryption at rest | Active Record `encrypts`, `PiiVault` | KYC identity is sealed per user with a data key wrapped by the non-exportable transit key `qasidpay-pii`. Account closure plus `pii_shred` after the retention period deletes the key, so every copy, backups included, becomes unreadable. The ledger is never touched. |
| Rate limits | `config/initializers/rack_attack.rb` | For example: 20 sign-ins per IP per minute, 5 per account, 50 API calls per key per second, per-device limits on the mobile API. |
| Bot defences | `BotGuard`, `PowGate`, `BehaviourRisk` | Proof-of-work when an IP or account looks automated; a behaviour score on every money-out (step-up at 40 or more, block at 75 or more); HMAC request signing for merchants who require it; honeytokens; canary accounts; SOC alert feed at `/ops/alerts`. |
| Step-up | `step_up_ok?`, passkey grant | A passkey grant is bound to the purpose, amount and payee. A grant for Rs 12,000 to one payee cannot pay Rs 20,000, or pay someone else (red-team attack su-01). |
| Four eyes | `MakerChecker`, `OpsApprovalPolicy` | KYC tier changes, reversals and settlement runs need a second ops user. A checker cannot approve a change that pays their own account (finding 10). |
| DualControl | `DualControl` | Payouts and withdrawals of Rs 500,000 or more, or a run of smaller ones that adds up to it, wait for a second approver. |
| MerchantBreaker | `MerchantBreaker` | Too many refunds in a window pause that merchant's refunds and payouts (409 `refunds_paused`). Customers can still pay. |
| MoneyOutFreeze | `LedgerMonitor`, `MoneyOutFreeze` | Section 4. Clearing needs two different ops users, enforced by a trigger. |
| LedgerAudit | `LedgerAudit` | An HMAC record for every journal entry, written in the same transaction. Seals are ed25519-signed through the vault and committed into the next block hash, so they are anchored on chain too. |
| Egress | `deploy/egress/proxy.rb` | CONNECT tunnels only, TLS ports only, only known client containers. It resolves the name itself, refuses private, loopback, link-local, metadata and CGNAT addresses, and connects to the exact IP it vetted, so DNS rebinding does not work. Webhook URLs are also vetted by `SafeHttp` when they are saved. |
| Load shedding | `W8::LoadShedder` | 503 plus `Retry-After` when a request waited too long in the queue, or the accept queue or worker backlog is too deep. |
| Supply chain | `bin/security-scan` | bundler-audit, Trivy (image, secrets, config) and a CycloneDX SBOM. Brakeman must report 0 warnings. |

![Security page: passkeys, two-factor codes, and every signed-in device with a "sign out" button](screenshots/web-security-1440.png)

![Four-eyes approvals: a KYC tier change waits for a second ops user; the decided list shows maker and checker](screenshots/ops-approvals.png)

## 9. Risk, AML and sanctions

```mermaid
flowchart LR
  tx["money-out request"] --> rules["RiskEngine rules<br/>velocity, structuring, account takeover,<br/>shared device, merchant risk score"]
  tx --> beh["BehaviourRisk score<br/>new device, new payee, mule signals"]
  rules -->|block| refuse["refused + RiskAlert"]
  beh -->|">= 75"| refuse
  beh -->|"40 to 74"| step["step-up: passkey, TOTP or biometric"]
  rules -->|review| alert["RiskAlert"]
  refuse --> case["risk case per customer or merchant"]
  alert --> case
  case --> act["ops: note, freeze money-out,<br/>file an STR (simulated FMU), close"]
  signup["sign-up, KYC, new payee,<br/>merchant onboarding"] --> scr["sanctions and PEP screening"]
  scr -->|"block / review"| case
```

- **Rules first.** `RiskEngine` holds simple, explainable rules: at most 10 transfers per user per minute,
  structuring (many transfers just under a threshold within an hour), account takeover (new device + new
  payee + Rs 25,000 or more), one browser behind three or more accounts, and a 0–100 merchant risk score
  from dispute, refund and decline rates (`W4-features.md` §5).
- **Cases.** High-severity alerts open one case per subject. Ops can freeze (blocks money out, never money in),
  release, or file a suspicious transaction report. The customer is never told about a report (no tipping-off).
- **KYC.** Tier upgrades go through a simulated NADRA Verisys check, then ops review, then a second ops user.
  Viewing a KYC record is audit-logged.
- **Sanctions and PEP screening.** A sandbox watchlist modelled on the UN, OFAC and NACTA list formats
  (every name invented). Matching normalises names, folds common transliterations (Hussain, Hussein, Husayn)
  and scores with Jaro-Winkler token pairing. Measured precision 0.96–1.0 and recall 1.0 on the labelled and
  held-out sets (`W8-parts/layers-sanctions.md`; the ci run prints the numbers in
  `W8-web-money-out-ci.txt`). The list is re-screened hourly when its version changes.
- **Money-out coverage.** Every web, API and mobile money-out path is scored. The paths that are deliberately
  not scored (standing-order runs, bills, merchant payouts, card authorisations, hosted checkout, moves
  between a user's own pots) are listed with the reason in `W8-redteam.md`.

![A risk case: account takeover alert, freeze and STR actions, recent transfers](screenshots/ops-risk-case-1440.png)

## 10. Mobile app security protocol

The React Native app (`mobile/`) talks to `/api/v1/mobile/*`. Every call except config, auth and
enrolment is a **signed request**. The full specification is
[`mobile/docs/PROTOCOL.md`](../mobile/docs/PROTOCOL.md).

### QP-SIG-1

The app signs one canonical string with a non-exportable P-256 key in the Android Keystore (StrongBox if
present) or the iOS Secure Enclave:

```
QP-SIG-1
POST
/api/v1/mobile/transfers
<SHA-256 of the exact body bytes>
<unix timestamp>
<nonce>
<device id>
<SHA-256 of the access token>
```

The server checks, in order: device active → timestamp within 60 s → signature → nonce not seen before
(kept 5 minutes) → access token valid, bound to this device and its token family → presence rule.

```mermaid
sequenceDiagram
  participant U as User
  participant A as App
  participant K as Hardware key store
  participant S as Server

  U->>A: send Rs 12,500 to Bilal
  A->>K: sign canonical string with qp_device_v1
  A->>K: sign the same string with qp_presence_v1
  K->>U: fingerprint or face prompt
  U-->>K: approved
  A->>S: POST + QP-Signature + QP-Presence-Signature + Idempotency-Key
  S->>S: verify both, body hash binds amount + payee
  S-->>A: 201
```

- **Presence.** Above Rs 10,000, and always for card reveal, card unfreeze, raising a limit, revoking
  another device and KYC, the app adds a second signature from a key that needs a biometric for every use.
  Because the body hash is in the signed string, the biometric approval binds the exact amount and payee.
- **Tokens.** Access tokens live 5 minutes and are bound to the device. Refresh tokens rotate on every use and are
  stored on the server only as SHA-256. Reusing an old refresh token revokes the device and the whole token
  family. The one exception is the device's own parallel refresh race, which answers 409 for at most 2
  losers per token (PROTOCOL §3).
- **No cache.** Mobile responses are `no-store`. The app never caches balances.
- **KYC biometrics.** Only hashes and verdicts are stored, never images.

The red team attacked the protocol with 12 attacks plus a control call (replay, nonce reuse, clock skew, body swap, path
swap, token and key swaps between devices, missing presence, refresh reuse, forged attestation). All
passed (`W8-redteam.md`, suite appsec, mb-00 to mb-12).

<p align="center">
  <img src="screenshots/mobile-confirm.png" alt="Mobile confirm screen: large payment needs a fingerprint or face signature" width="30%">
  &nbsp;
  <img src="screenshots/mobile-devices.png" alt="Mobile security and devices screen" width="30%">
</p>

The images are the labelled RN-web preview: the same React components rendered in a browser with the
native module mocked and data recorded from the live API (`W12-mobile.md`).

## 11. Performance design

| Decision | Why | Result |
|---|---|---|
| PgBouncer in transaction mode | Many Puma threads, few Postgres connections | No session state through it: no `SET`, only transaction-scoped advisory locks, no `LISTEN`. The relayer and migrations connect directly. |
| Puma 8 workers × 5 threads, YJIT | Measured with a worker/thread matrix (`W3-puma-matrix.txt`) | Default config |
| Hot accounts + checkpoints | Do not serialise a busy merchant | Balance read 38.7 ms → 0.2 ms |
| Micro-batched settlement | Throughput scales with blocks, not transactions | Settler 103/s → 166/s; settlement p95 10.0 s → 1.22 s |
| Outbox, no job per payment | Jobs per payment were 3 | 0 |
| Cached read models for dashboards | Dashboards must not compete with payments | `MerchantStats`, `OpsStats`; money decisions never read a cache |
| Query budgets | Catch N+1 and query creep in tests | `test/integration/query_budget_test.rb` |
| Streaming exports | 155,646 postings took +832 MB of memory | Keyset batches + streamed body: +130 MB, first byte after 43 ms |
| `synchronous_commit` stays on | It is money | – |

All "before → after" numbers are from `FINAL-report.md` §5.

**Load results** (one laptop, Docker Desktop with 10 CPUs and 14 GB):

| Scenario | Result | Evidence |
|---|---|---|
| P2P transfers, constant 450/s for 60 s | 27,001 requests, p50 16.1 ms, p95 44.5 ms, p99 71.5 ms, 0 dropped | `W3-p2p-450rps-60s-timeseries.txt` |
| Double spend: 50 × Rs 100 from Rs 500 | exactly 5 succeed, 45 refused, final balance 0 | `FINAL-report.md` §5 |
| Idempotency storm: 50 × the same key | exactly 1 transfer (1 × 201, 49 × 409) | `FINAL-report.md` §5 |
| Hot merchant, 100 payments/s | p50 48 ms, p95 272 ms | `FINAL-report.md` §5 |
| 30-minute soak | 35,061 requests, 0 errors, p50 18 / p95 57 / p99 217 ms, 0 money lost or doubled | `W8-parts/load.md` |
| Regression guard (`bin/perf-check`), 300/s | p95 43.6 ms and 56.3 ms in quiet minutes on the current build | `W8-perf-check-final2.txt` |

**The host matters.** The same build that passes the perf guard in a quiet minute fails minutes later when
other apps on the laptop use 1 to 4.6 cores, with p95 rising from tens of milliseconds to seconds. The
investigation found no code cause: per-request CPU and query counts were unchanged
(`W8-perf-check-final2.txt`). The CPU cost of about 77 ms per payment caps the hot-merchant path at about
130 payments per second on this laptop (`FINAL-report.md` §10).

## 12. Testing and the red team

```mermaid
flowchart LR
  unit["unit + integration<br/>468 runs"] --> prop["property-based ledger tests<br/>random sequences, shrinking"]
  prop --> race["real-thread race tests<br/>threads behind a barrier"]
  race --> budget["query budgets"]
  budget --> ui["UI checks: every route x 3 widths,<br/>CSP, overflow, a11y"]
  ui --> e2e["real-browser E2E<br/>43 steps, 5 personas"]
  e2e --> load["k6 benchmarks, soak,<br/>spike, chaos"]
  load --> rt["red team: 263 attacks<br/>from attacker containers"]
  rt --> inv["after every suite:<br/>LedgerVerifier + invariants"]
```

| Layer | What | Latest result |
|---|---|---|
| Test suite | Unit, integration, policies, channels, services, plus Brakeman | 468 runs, 6,485 assertions, 0 failures; 0 Brakeman warnings (`W8-web-money-out-ci.txt`) |
| Property-based ledger tests | Random sequences of top-ups, transfers, payments, refunds, settlements, FX and pot moves, including ones that must be refused. Asserts trial balance per currency, no drift, safeguarding, no ghosts, no negative wallets. A failure is shrunk to a minimal sequence. | 25 sequences × 30 operations in ci (`test/services/ledger_property_test.rb`) |
| Race tests | Real threads behind a barrier, for every check-then-act (`test/services/w4/concurrency_test.rb`, `test/services/w8/money_races_test.rb`) | in the suite |
| UI checks | `W5-shoot.js`: all routes at 1440/1024/390, light and dark | 210 page views: 0 horizontal scroll, 0 unlabelled fields (`W5-index.md`) |
| Browser E2E | `W6-e2e.js` drives Chrome as a new customer, Bilal, Hamza and two ops users | 43/43 steps, 0 CSP violations, 0 HTTP 5xx (`W6-e2e/W6-e2e.txt`) |
| Mobile | Live API e2e with the app's own client and software keys | 29/29 steps (`W12-api-e2e.txt`) |
| Red team | 11 suites (`bin/redteam list`) from attacker containers with no secrets, plus a 1,024-address botnet container | 263 attacks: 256 pass, 0 fail, 0 error, 7 skip (`W8-redteam.md`) |

**How the red team works.** Each attack is a script in `redteam/` that runs from a container with only the
network position of an outsider or a compromised peer: no vault AppRole, no database credentials. After
each suite an **oracle** checks the database ground truth for every attack, then the ledger invariants and
the verifier run. A 429 or 503 counts as "not asked", never as a pass.

Areas covered: money races on every money endpoint (200-way), IDOR sweeps over every route and persona,
a coverage-guided fuzzer (22,000 cases, 0 × 5xx at the end), CSRF, XSS, SSRF, CSV injection, timing
attacks, nine kinds of bots including an LLM-style agent with human timing, chain crash / partition /
byzantine / clock-skew / key-theft drills, and load, soak, spike and chaos runs that kill processes
mid-payment.

**The 7 skips.** Five money-out race attacks skip because the sandbox book on the test machine is under
an active MoneyOutFreeze, which only two human ops users may clear. Each one is proven with real threads in
ci instead. Two more (interest on pots, budget enforcement) are not applicable: pots pay no interest and
budgets are advisory (`W8-redteam.md`, final verification).

**What it found.** The `W8-redteam.md` table lists 48 findings. Each one was fixed and has a regression test
or a harness fix. Examples: a sign-in with `email[]=` skipped lockout and throttles; a forged receipt in one
batch made 149 innocent settlement legs fail; one key produced two transfers when a lease expired; validator
RPC allowed an unauthenticated vote for a new validator.

## 13. Known limits and what production would change

This is a learning and demonstration build. These limits are real:

| Limit | Today | What production would need |
|---|---|---|
| No real money rails | `banksim` stands in for the bank, Raast title lookup, billers and NADRA. The card network, FX rates and suspicious-transaction filing to the FMU are simulated inside the app. | Contracts and certified integrations with a sponsor bank, a card scheme processor, NADRA and the regulator's reporting systems. An EMI licence. |
| Vault unseal | The vault auto-unseals from a key file on the same machine (`.vault/unseal.key`). | Auto-unseal through a cloud KMS or HSM, or Shamir key shares held by different people. |
| One machine | Everything, including all 4 validators, runs on one laptop. | Separate machines or zones for validators, database, settler and workers. `config/deploy.yml` (Kamal 2) describes the roles but has only been validated as configuration (`bundle exec kamal config`), never deployed. |
| Database | One Postgres container. This repository sets up no replica and no backup or point-in-time recovery tooling. | Streaming replicas, tested backups and PITR. |
| Performance numbers | Measured on a laptop and sensitive to other apps on it. The perf guard needs a quiet host. Hot-merchant 150 payments/s at p95 < 200 ms needs the settler, validators and workers on separate machines. | Re-measure on production hardware. |
| Mobile | The Android debug and release APKs build (`W12-android-build.txt`). The iOS project has never been built with Xcode. Attestation runs in sandbox mode by default (`MOBILE_ATTESTATION=sandbox`). No store release. | Build and test on iOS; real Play Integrity and App Attest; store review. |
| Observability | Jaeger keeps traces in memory and its UI has no authentication. | Authenticated, persistent tracing, metrics and alerting. |
| Bot tuning | A distributed credential stuffer's wrong passwords pass undetected before the global "under attack" trigger. | Tune `BOT_ATTACK_FAILURES` against real failure rates. |
| Chain | A private chain run by one operator. It proves the ledger was not rewritten after anchoring; it is not decentralised trust. | Validators run by independent parties if third-party trust is the goal. |

None of these limits weakens the ledger rules. Those are enforced by the database itself, and they hold in
every environment.
